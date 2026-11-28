package vpnit;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import vpnit.crypto.Keys;
import vpnit.proto.Cidr;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

import static org.junit.jupiter.api.Assertions.*;

class PeerAdminTest {
    final byte[] serverPriv = Keys.generatePrivateKey();
    final byte[] serverPub = Keys.publicKey(serverPriv);

    String serverConf(String peers) {
        return """
                # my server
                [Interface]
                PrivateKey = %s
                Address = 10.99.0.1/24
                ListenPort = 51820
                PublicEndpoint = 203.0.113.7:51820
                %s""".formatted(Keys.encode(serverPriv), peers);
    }

    static String peer(String name, byte[] pub, String ip) {
        return "\n[Peer]\nName = %s\nPublicKey = %s\nAllowedIPs = %s/32\n".formatted(name, Keys.encode(pub), ip);
    }

    @Test
    void allocatesLowestFreeAddress() {
        byte[] a = Keys.publicKey(Keys.generatePrivateKey());
        byte[] b = Keys.publicKey(Keys.generatePrivateKey());
        Config cfg = Config.parse(serverConf(peer("a", a, "10.99.0.2") + peer("b", b, "10.99.0.4")));
        assertEquals("10.99.0.3", PeerAdmin.format(PeerAdmin.allocateAddress(cfg)), "fills the gap, skips the server's .1");
        assertEquals("10.99.0.2", PeerAdmin.format(PeerAdmin.allocateAddress(Config.parse(serverConf("")))));
    }

    @Test
    void reportsFullSubnet() {
        Config cfg = Config.parse(serverConf("").replace("10.99.0.1/24", "10.99.0.1/30")); // hosts .1 (server) and .2
        byte[] a = Keys.publicKey(Keys.generatePrivateKey());
        Config full = Config.parse(serverConf(peer("a", a, "10.99.0.2")).replace("10.99.0.1/24", "10.99.0.1/30"));
        assertEquals("10.99.0.2", PeerAdmin.format(PeerAdmin.allocateAddress(cfg)));
        assertThrows(IllegalStateException.class, () -> PeerAdmin.allocateAddress(full));
    }

    @Test
    void appendAndRemoveKeepOtherContentAndPermissions(@TempDir Path dir) throws Exception {
        Path f = dir.resolve("server.conf");
        byte[] a = Keys.publicKey(Keys.generatePrivateKey());
        byte[] b = Keys.publicKey(Keys.generatePrivateKey());
        Files.writeString(f, serverConf(peer("alice", a, "10.99.0.2")));
        Files.setPosixFilePermissions(f, PosixFilePermissions.fromString("rw-r-----"));

        PeerAdmin.appendPeer(f, "bob", b, "10.99.0.3/32");
        Config cfg = Config.load(f);
        assertEquals(2, cfg.peers().size());
        assertEquals("bob", cfg.peers().get(1).name());
        assertEquals("rw-r-----", PosixFilePermissions.toString(Files.getPosixFilePermissions(f)), "mode kept");

        assertTrue(PeerAdmin.removePeer(f, a));
        String text = Files.readString(f);
        assertTrue(text.startsWith("# my server"), "comments outside the removed section survive:\n" + text);
        cfg = Config.parse(text);
        assertEquals(1, cfg.peers().size());
        assertEquals("bob", cfg.peers().getFirst().name());
        assertFalse(PeerAdmin.removePeer(f, a), "already gone");
        assertEquals("rw-r-----", PosixFilePermissions.toString(Files.getPosixFilePermissions(f)));
        try (var s = Files.list(dir)) {
            assertEquals(1, s.count(), "no temp files left behind");
        }
    }

    @Test
    void inviteRoundTrip() {
        byte[] clientPriv = Keys.generatePrivateKey();
        Invite i = new Invite("203.0.113.7:51820", serverPub, "10.99.0.5/24", Cidr.parse("10.99.0.0/24"), clientPriv);
        String code = i.encode();
        assertTrue(code.startsWith("vpnit1:"));
        Invite back = Invite.decode("  " + code + "\n");
        assertEquals("203.0.113.7:51820", back.endpoint());
        assertArrayEquals(serverPub, back.serverPublicKey());
        assertEquals("10.99.0.5/24", back.address());
        assertArrayEquals(clientPriv, back.clientPrivateKey());

        Invite noKey = Invite.decode(new Invite("vpn.example.com:51820", serverPub, "10.99.0.5/24",
                Cidr.parse("10.99.0.0/24"), null).encode());
        assertFalse(noKey.hasPrivateKey());

        assertThrows(IllegalArgumentException.class, () -> Invite.decode("hello"));
        assertThrows(IllegalArgumentException.class, () -> Invite.decode("vpnit1:!!!"));
        assertThrows(IllegalArgumentException.class, () -> Invite.decode(code.substring(0, 30)));
    }

    @Test
    void inviteMakesAWorkingClientConfig() {
        byte[] clientPriv = Keys.generatePrivateKey();
        Invite i = new Invite("203.0.113.7:51820", serverPub, "10.99.0.5/24", Cidr.parse("10.99.0.0/24"), clientPriv);
        Config split = Config.parse(i.toClientConfig(clientPriv, false));
        assertEquals(java.util.List.of(Cidr.parse("10.99.0.0/24")), split.peers().getFirst().allowedIps());
        assertEquals("split", ClientSetup.mode(split));
        Config full = Config.parse(i.toClientConfig(clientPriv, true));
        assertEquals("full", ClientSetup.mode(full));
        assertArrayEquals(serverPub, full.peers().getFirst().publicKey());
        assertEquals(25, full.peers().getFirst().persistentKeepalive());
    }

    @Test
    void clientSetupUsesInviteKeyOrOwnKey(@TempDir Path dir) throws Exception {
        Path conf = dir.resolve("sub").resolve("client.conf");
        Invite noKey = new Invite("203.0.113.7:51820", serverPub, "10.99.0.5/24", Cidr.parse("10.99.0.0/24"), null);

        // No key anywhere yet: an invite made for a self-generated key can't be used.
        assertThrows(IllegalArgumentException.class, () -> ClientSetup.fromInvite(conf, noKey, false));

        String pub = ClientSetup.ensureKey(conf); // "Generate my key"
        assertTrue(Files.exists(ClientSetup.keyFile(conf)));
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(ClientSetup.keyFile(conf))));
        assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(conf.getParent())));

        ClientSetup.Result r = ClientSetup.fromInvite(conf, noKey, true);
        assertEquals(pub, r.publicKey(), "the generated key is used");
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(conf)));
        assertEquals(pub, ClientSetup.ensureKey(conf), "and it is stable");

        byte[] given = Keys.generatePrivateKey();
        Invite withKey = new Invite("203.0.113.7:51820", serverPub, "10.99.0.6/24", Cidr.parse("10.99.0.0/24"), given);
        assertEquals(Keys.encode(Keys.publicKey(given)), ClientSetup.fromInvite(conf, withKey, false).publicKey());
    }
}
