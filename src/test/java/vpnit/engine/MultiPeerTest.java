package vpnit.engine;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import vpnit.Config;
import vpnit.crypto.Keys;
import vpnit.proto.Cidr;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.nio.channels.DatagramChannel;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static vpnit.engine.DeviceTest.FakeClock;
import static vpnit.engine.DeviceTest.FakeTun;
import static vpnit.engine.DeviceTest.await;
import static vpnit.engine.DeviceTest.ipv4;

/**
 * Hub-and-spoke: one server (10.99.0.1) with two clients (10.99.0.2, 10.99.0.3), like a VPN server on EC2.
 */
class MultiPeerTest {
    final FakeClock clock = new FakeClock();
    final List<AutoCloseable> toClose = new ArrayList<>();

    final byte[] serverPriv = Keys.generatePrivateKey();
    final byte[] c1Priv = Keys.generatePrivateKey();
    final byte[] c2Priv = Keys.generatePrivateKey();
    final byte[] serverPub = Keys.publicKey(serverPriv);
    final byte[] c1Pub = Keys.publicKey(c1Priv);
    final byte[] c2Pub = Keys.publicKey(c2Priv);

    final FakeTun serverTun = new FakeTun();
    final FakeTun c1Tun = new FakeTun();
    final FakeTun c2Tun = new FakeTun();

    Device server;
    int serverPort;

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : toClose) c.close();
    }

    void startServer() throws IOException {
        DatagramChannel udp = DatagramChannel.open().bind(new InetSocketAddress("127.0.0.1", 0));
        serverPort = ((InetSocketAddress) udp.getLocalAddress()).getPort();
        server = device(serverPriv, serverTun, udp, List.of(
                new Config.PeerConfig(c1Pub, List.of(Cidr.parse("10.99.0.2/32")), null, 0),
                new Config.PeerConfig(c2Pub, List.of(Cidr.parse("10.99.0.3/32")), null, 0)));
    }

    Device client(byte[] priv, FakeTun tun, int targetPort) throws IOException {
        return device(priv, tun, DatagramChannel.open().bind(new InetSocketAddress("127.0.0.1", 0)), List.of(
                new Config.PeerConfig(serverPub, List.of(Cidr.parse("10.99.0.0/24")), "127.0.0.1:" + targetPort, 0)));
    }

    Device device(byte[] priv, FakeTun tun, DatagramChannel udp, List<Config.PeerConfig> peers) {
        Device d = new Device(priv, peers, tun, udp, clock);
        d.start(false);
        toClose.add(d);
        return d;
    }

    @Test
    void serverRoutesEachReplyToTheRightClient() throws Exception {
        startServer();
        client(c1Priv, c1Tun, serverPort);
        client(c2Priv, c2Tun, serverPort);

        c1Tun.fromOs.add(ipv4("10.99.0.2", "10.99.0.1", "from c1"));
        c2Tun.fromOs.add(ipv4("10.99.0.3", "10.99.0.1", "from c2"));
        assertNotNull(serverTun.delivered());
        assertNotNull(serverTun.delivered());

        byte[] toC1 = ipv4("10.99.0.1", "10.99.0.2", "for c1");
        byte[] toC2 = ipv4("10.99.0.1", "10.99.0.3", "for c2");
        serverTun.fromOs.add(toC2);
        serverTun.fromOs.add(toC1);
        assertArrayEquals(toC1, c1Tun.delivered());
        assertArrayEquals(toC2, c2Tun.delivered());
        assertNull(c1Tun.deliveredQuickly(), "c1 must not receive c2's traffic");
        assertNull(c2Tun.deliveredQuickly());
    }

    @Test
    void clientCannotImpersonateTheOtherClient() throws Exception {
        startServer();
        client(c1Priv, c1Tun, serverPort);
        // c1 is authenticated, but uses c2's inner address as its source.
        c1Tun.fromOs.add(ipv4("10.99.0.3", "10.99.0.1", "I am c2, honest"));
        assertNull(serverTun.deliveredQuickly());
    }

    @Test
    void clientToClientGoesThroughTheServer() throws Exception {
        startServer();
        client(c1Priv, c1Tun, serverPort);
        client(c2Priv, c2Tun, serverPort);
        c2Tun.fromOs.add(ipv4("10.99.0.3", "10.99.0.1", "c2 says hi")); // c2 connects so the server knows its endpoint
        assertNotNull(serverTun.delivered());

        byte[] p = ipv4("10.99.0.2", "10.99.0.3", "c1 -> c2");
        c1Tun.fromOs.add(p);
        byte[] atServer = serverTun.delivered();
        assertArrayEquals(p, atServer, "arrives in the server's TUN, decrypted");
        // In real life the server's kernel (ip_forward=1) now routes it back out of the same TUN; simulate that:
        serverTun.fromOs.add(atServer);
        assertArrayEquals(p, c2Tun.delivered(), "re-encrypted with c2's session");
    }

    @Test
    void serverFollowsClientWhenItsAddressChanges() throws Exception {
        startServer();
        try (Relay nat = new Relay(new InetSocketAddress("127.0.0.1", serverPort))) {
            client(c1Priv, c1Tun, nat.frontPort());
            c1Tun.fromOs.add(ipv4("10.99.0.2", "10.99.0.1", "before"));
            assertNotNull(serverTun.delivered());
            Peer c1AtServer = server.peer(c1Pub);
            int oldPort = c1AtServer.endpoint.getPort();
            assertEquals(nat.backPort(), oldPort);

            nat.rebind(); // the "NAT" now uses a new external port, like a phone switching from Wi-Fi to 4G

            c1Tun.fromOs.add(ipv4("10.99.0.2", "10.99.0.1", "after"));
            assertNotNull(serverTun.delivered());
            await(() -> c1AtServer.endpoint.getPort() == nat.backPort());
            assertNotEquals(oldPort, c1AtServer.endpoint.getPort());

            byte[] reply = ipv4("10.99.0.1", "10.99.0.2", "reply to the new address");
            serverTun.fromOs.add(reply);
            assertArrayEquals(reply, c1Tun.delivered());
        }
    }

    @Test
    void peersCanBeAddedAndRemovedWhileRunning() throws Exception {
        // Server starts knowing only c1.
        DatagramChannel udp = DatagramChannel.open().bind(new InetSocketAddress("127.0.0.1", 0));
        serverPort = ((InetSocketAddress) udp.getLocalAddress()).getPort();
        server = device(serverPriv, serverTun, udp, List.of(
                new Config.PeerConfig(c1Pub, List.of(Cidr.parse("10.99.0.2/32")), null, 0)));
        client(c2Priv, c2Tun, serverPort);

        c2Tun.fromOs.add(ipv4("10.99.0.3", "10.99.0.1", "before add"));
        assertNull(serverTun.deliveredQuickly(), "unknown client is ignored");

        server.addPeer(new Config.PeerConfig(c2Pub, List.of(Cidr.parse("10.99.0.3/32")), null, 0));
        DeviceTest.FakeClock c = clock;
        c.advanceSeconds(6); // let the client's handshake retry timer fire
        for (Device d : List.of(server)) d.tick();
        toClose.stream().filter(x -> x != server).forEach(x -> ((Device) x).tick());
        assertNotNull(serverTun.delivered(), "after add-peer the client gets through (queued packet or retry)");

        assertThrows(IllegalArgumentException.class,
                () -> server.addPeer(new Config.PeerConfig(c2Pub, List.of(Cidr.parse("10.99.0.9/32")), null, 0)),
                "same key twice");
        assertThrows(IllegalArgumentException.class,
                () -> server.addPeer(new Config.PeerConfig(Keys.publicKey(Keys.generatePrivateKey()),
                        List.of(Cidr.parse("10.99.0.3/32")), null, 0)),
                "overlapping AllowedIPs");

        assertTrue(server.removePeer(c2Pub));
        assertFalse(server.removePeer(c2Pub));
        c2Tun.fromOs.add(ipv4("10.99.0.3", "10.99.0.1", "after remove"));
        assertNull(serverTun.deliveredQuickly(), "removed client's session keys are gone");
        assertEquals(1, server.peerStats().size());
    }

    @Test
    void statusListsPeersHandshakesAndTraffic() throws Exception {
        startServer();
        client(c1Priv, c1Tun, serverPort);
        c1Tun.fromOs.add(ipv4("10.99.0.2", "10.99.0.1", "hello"));
        assertNotNull(serverTun.delivered());
        await(() -> server.peer(c1Pub).current != null);
        clock.advanceSeconds(42);

        String s = server.status();
        assertTrue(s.contains("public key: " + Keys.encode(serverPub)), s);
        assertTrue(s.contains("peer: " + Keys.encode(c1Pub)), s);
        assertTrue(s.contains("peer: " + Keys.encode(c2Pub)), s);
        assertTrue(s.contains("latest handshake: 42 seconds ago"), s);
        assertTrue(s.contains("latest handshake: never"), "c2 never connected:\n" + s);
        assertTrue(s.contains("allowed ips: 10.99.0.2/32"), s);
        assertTrue(s.matches("(?s).*transfer: \\d+ B received, \\d+ B sent.*"), s);
    }

    /** A tiny UDP "NAT": clients talk to {@code front}; it forwards to the server from {@code back}. */
    static final class Relay implements AutoCloseable {
        private final DatagramChannel front;
        private final InetSocketAddress server;
        private volatile DatagramChannel back;
        private volatile InetSocketAddress client;

        Relay(InetSocketAddress server) throws IOException {
            this.server = server;
            this.front = DatagramChannel.open().bind(new InetSocketAddress("127.0.0.1", 0));
            this.back = newBack();
            Thread.ofPlatform().daemon(true).start(() -> pump(front, true));
        }

        private DatagramChannel newBack() throws IOException {
            DatagramChannel ch = DatagramChannel.open().bind(new InetSocketAddress("127.0.0.1", 0));
            Thread.ofPlatform().daemon(true).start(() -> pump(ch, false));
            return ch;
        }

        private void pump(DatagramChannel from, boolean isFront) {
            ByteBuffer buf = ByteBuffer.allocate(65535);
            try {
                while (true) {
                    buf.clear();
                    InetSocketAddress src = (InetSocketAddress) from.receive(buf);
                    buf.flip();
                    if (isFront) {
                        client = src;
                        back.send(buf, server);
                    } else if (client != null) {
                        front.send(buf, client);
                    }
                }
            } catch (ClosedChannelException e) {
                // rebind() or close()
            } catch (IOException e) {
                throw new RuntimeException(e);
            }
        }

        void rebind() throws IOException {
            DatagramChannel old = back;
            back = newBack();
            old.close();
        }

        int frontPort() {
            return port(front);
        }

        int backPort() {
            return port(back);
        }

        private static int port(DatagramChannel ch) {
            try {
                return ((InetSocketAddress) ch.getLocalAddress()).getPort();
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        }

        @Override
        public void close() throws IOException {
            front.close();
            back.close();
        }
    }
}
