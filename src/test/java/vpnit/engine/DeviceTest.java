package vpnit.engine;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import vpnit.Config;
import vpnit.crypto.Keys;
import vpnit.proto.Cidr;
import vpnit.proto.Session;
import vpnit.sys.PacketDevice;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.channels.DatagramChannel;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Two complete Devices talking over real localhost UDP, with in-memory TUNs and a fake clock.
 * "client" (10.99.0.1) knows the server's endpoint; "server" (10.99.0.2) learns the client's.
 */
class DeviceTest {
    static final class FakeClock implements Clock {
        final AtomicLong nanos = new AtomicLong(1_000_000_000L);

        public long nanos() { return nanos.get(); }
        public long wallNanos() { return 1_700_000_000_000_000_000L + nanos.get(); }
        void advanceSeconds(long s) { nanos.addAndGet(TimeUnit.SECONDS.toNanos(s)); }
    }

    static final class FakeTun implements PacketDevice {
        final LinkedBlockingQueue<byte[]> fromOs = new LinkedBlockingQueue<>();   // what the "OS" sends into the VPN
        final LinkedBlockingQueue<byte[]> toOs = new LinkedBlockingQueue<>();     // what the VPN delivered
        private static final byte[] CLOSE = new byte[0];

        public int read(byte[] dst) throws IOException {
            try {
                byte[] p = fromOs.take();
                if (p == CLOSE) throw new IOException("closed");
                System.arraycopy(p, 0, dst, 0, p.length);
                return p.length;
            } catch (InterruptedException e) {
                throw new IOException(e);
            }
        }

        public void write(byte[] src, int off, int len) {
            toOs.add(Arrays.copyOfRange(src, off, off + len));
        }

        public String name() { return "fake"; }

        public void close() { fromOs.add(CLOSE); }

        byte[] delivered() throws InterruptedException { return toOs.poll(3, TimeUnit.SECONDS); }

        byte[] deliveredQuickly() throws InterruptedException { return toOs.poll(300, TimeUnit.MILLISECONDS); }
    }

    final FakeClock clock = new FakeClock();
    final byte[] clientPriv = Keys.generatePrivateKey();
    final byte[] serverPriv = Keys.generatePrivateKey();
    final byte[] clientPub = Keys.publicKey(clientPriv);
    final byte[] serverPub = Keys.publicKey(serverPriv);
    final FakeTun clientTun = new FakeTun();
    final FakeTun serverTun = new FakeTun();
    final List<Device> devices = new ArrayList<>();
    Device client;
    Device server;

    @BeforeEach
    void setUp() throws IOException {
        DatagramChannel serverUdp = DatagramChannel.open().bind(new InetSocketAddress("127.0.0.1", 0));
        int serverPort = ((InetSocketAddress) serverUdp.getLocalAddress()).getPort();
        server = start(serverPriv, serverTun, serverUdp,
                new Config.PeerConfig(clientPub, List.of(Cidr.parse("10.99.0.1/32")), null, 0));
        client = start(clientPriv, clientTun, DatagramChannel.open().bind(new InetSocketAddress("127.0.0.1", 0)),
                new Config.PeerConfig(serverPub, List.of(Cidr.parse("10.99.0.2/32")), "127.0.0.1:" + serverPort, 0));
    }

    Device start(byte[] priv, FakeTun tun, DatagramChannel udp, Config.PeerConfig peer) {
        Device d = new Device(priv, List.of(peer), tun, udp, clock);
        d.start(false); // no timer thread: tests call tick() after moving the fake clock
        devices.add(d);
        return d;
    }

    @AfterEach
    void tearDown() {
        devices.forEach(Device::close);
    }

    @Test
    void firstPacketTriggersHandshakeAndIsDelivered() throws Exception {
        byte[] ping = ipv4("10.99.0.1", "10.99.0.2", "ping");
        clientTun.fromOs.add(ping);
        assertArrayEquals(ping, serverTun.delivered(), "queued during handshake, then delivered");

        byte[] pong = ipv4("10.99.0.2", "10.99.0.1", "pong");
        serverTun.fromOs.add(pong);
        assertArrayEquals(pong, clientTun.delivered(), "server learned the client's endpoint and can reply");
    }

    @Test
    void manyPacketsBothWays() throws Exception {
        handshake();
        for (int i = 0; i < 200; i++) {
            clientTun.fromOs.add(ipv4("10.99.0.1", "10.99.0.2", "c" + i));
            serverTun.fromOs.add(ipv4("10.99.0.2", "10.99.0.1", "s" + i));
        }
        for (int i = 0; i < 200; i++) {
            assertNotNull(serverTun.delivered());
            assertNotNull(clientTun.delivered());
        }
    }

    @Test
    void spoofedInnerSourceIsDropped() throws Exception {
        handshake();
        // Authenticated as the client, but claims to be 10.99.0.77, which isn't in the client's AllowedIPs.
        clientTun.fromOs.add(ipv4("10.99.0.77", "10.99.0.2", "spoof"));
        assertNull(serverTun.deliveredQuickly());
        byte[] ok = ipv4("10.99.0.1", "10.99.0.2", "legit");
        clientTun.fromOs.add(ok);
        assertArrayEquals(ok, serverTun.delivered());
    }

    @Test
    void packetsWithNoRouteAreDropped() throws Exception {
        handshake();
        clientTun.fromOs.add(ipv4("10.99.0.1", "8.8.8.8", "nowhere")); // not in the server's AllowedIPs (/32)
        assertNull(serverTun.deliveredQuickly());
    }

    @Test
    void unknownKeyCannotConnect() throws Exception {
        FakeTun eveTun = new FakeTun();
        int serverPort = serverPort();
        // Eve claims the server's real public key as her peer, but the server doesn't know Eve's key.
        start(Keys.generatePrivateKey(), eveTun, DatagramChannel.open().bind(new InetSocketAddress("127.0.0.1", 0)),
                new Config.PeerConfig(serverPub, List.of(Cidr.parse("10.99.0.0/24")), "127.0.0.1:" + serverPort, 0));
        eveTun.fromOs.add(ipv4("10.99.0.1", "10.99.0.2", "let me in"));
        assertNull(serverTun.deliveredQuickly());
    }

    @Test
    void rekeysAfterTwoMinutesWithoutLosingTraffic() throws Exception {
        handshake();
        Session before = currentSession(client, serverPub);

        clock.advanceSeconds(121);
        client.tick(); // initiator's rekey timer fires
        await(() -> currentSession(client, serverPub) != before);
        Session after = currentSession(client, serverPub);
        assertNotEquals(before.localIndex(), after.localIndex());

        byte[] p = ipv4("10.99.0.1", "10.99.0.2", "after rekey");
        clientTun.fromOs.add(p);
        assertArrayEquals(p, serverTun.delivered());
        byte[] q = ipv4("10.99.0.2", "10.99.0.1", "reply after rekey");
        serverTun.fromOs.add(q);
        assertArrayEquals(q, clientTun.delivered());
    }

    @Test
    void expiredSessionsAreDiscardedAndRecreatedOnDemand() throws Exception {
        handshake();
        clock.advanceSeconds(181);
        client.tick();
        server.tick();
        assertNull(currentSession(client, serverPub), "keys older than 180 s are wiped");
        assertNull(currentSession(server, clientPub));

        byte[] p = ipv4("10.99.0.1", "10.99.0.2", "new session please");
        clientTun.fromOs.add(p);
        assertArrayEquals(p, serverTun.delivered());
    }

    @Test
    void reconnectsQuicklyAfterTheServerRestarts() throws Exception {
        handshake();
        int port = serverPort();
        server.close(); // the server forgets every session, as after a restart
        try (FakeTun newServerTun = new FakeTun()) {
            // Closing a channel while the old udp-reader is blocked in receive() frees the port a moment later.
            DatagramChannel sameAddress = null;
            for (int i = 0; sameAddress == null; i++) {
                try {
                    sameAddress = DatagramChannel.open().bind(new InetSocketAddress("127.0.0.1", port));
                } catch (java.net.BindException e) {
                    if (i > 100) throw e;
                    Thread.sleep(20);
                }
            }
            Device restarted = start(serverPriv, newServerTun, sameAddress,
                    new Config.PeerConfig(clientPub, List.of(Cidr.parse("10.99.0.1/32")), null, 0));

            // The client still has a valid-looking session and keeps using it: the new server drops these.
            clientTun.fromOs.add(ipv4("10.99.0.1", "10.99.0.2", "lost"));
            assertNull(newServerTun.deliveredQuickly());

            clock.advanceSeconds(16); // sent data, no reply for > KEEPALIVE_TIMEOUT + REKEY_TIMEOUT
            client.tick();
            await(() -> currentSession(restarted, clientPub) != null || restarted.peer(clientPub).next != null);
            byte[] p = ipv4("10.99.0.1", "10.99.0.2", "after restart");
            clientTun.fromOs.add(p);
            assertArrayEquals(p, newServerTun.delivered(), "recovered in seconds, not after the 2-minute rekey");
        }
    }

    @Test
    void handshakeRetriesThenGivesUp() throws Exception {
        server.close(); // nobody answers
        clientTun.fromOs.add(ipv4("10.99.0.1", "10.99.0.2", "into the void"));
        Peer peer = client.peer(serverPub);
        await(() -> pending(peer) != null);
        int firstIndex = pending(peer).localIndex();

        clock.advanceSeconds(6);
        client.tick();
        assertNotEquals(firstIndex, pending(peer).localIndex(), "retried with a fresh handshake");

        clock.advanceSeconds(90);
        client.tick();
        assertNull(pending(peer), "gave up after REKEY_ATTEMPT_TIME");
        synchronized (peer) {
            assertTrue(peer.queue.isEmpty());
        }
    }

    @Test
    void passiveKeepaliveIsSentAfterReceivingData() throws Exception {
        handshake();
        Peer serverSide = server.peer(clientPub);
        clientTun.fromOs.add(ipv4("10.99.0.1", "10.99.0.2", "one-way"));
        assertNotNull(serverTun.delivered());
        long sentBefore = serverSide.lastSentNanos;

        clock.advanceSeconds(11);
        server.tick();
        await(() -> serverSide.lastSentNanos != sentBefore);
    }

    // ---------------------------------------------------------------------------------------------------- helpers

    void handshake() throws Exception {
        byte[] p = ipv4("10.99.0.1", "10.99.0.2", "hello");
        clientTun.fromOs.add(p);
        assertArrayEquals(p, serverTun.delivered());
        // Wait until the server has promoted its session (it does so on the first data packet).
        await(() -> currentSession(server, clientPub) != null);
    }

    int serverPort() {
        return client.peer(serverPub).endpoint.getPort();
    }

    static Session currentSession(Device d, byte[] peerKey) {
        Peer p = d.peer(peerKey);
        synchronized (p) {
            return p.current;
        }
    }

    static Peer.Pending pending(Peer p) {
        synchronized (p) {
            return p.pending;
        }
    }

    static void await(BooleanSupplier cond) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3);
        while (!cond.getAsBoolean()) {
            if (System.nanoTime() > deadline) fail("condition not met within 3 s");
            Thread.sleep(10);
        }
    }

    /** A minimal IPv4 packet (protocol 253 = "experimental"); checksums aren't checked by the VPN. */
    static byte[] ipv4(String src, String dst, String payload) {
        byte[] data = payload.getBytes();
        byte[] p = new byte[20 + data.length];
        p[0] = 0x45;
        p[2] = (byte) (p.length >>> 8);
        p[3] = (byte) p.length;
        p[8] = 64;
        p[9] = (byte) 253;
        System.arraycopy(InetAddress.ofLiteral(src).getAddress(), 0, p, 12, 4);
        System.arraycopy(InetAddress.ofLiteral(dst).getAddress(), 0, p, 16, 4);
        System.arraycopy(data, 0, p, 20, data.length);
        return p;
    }
}
