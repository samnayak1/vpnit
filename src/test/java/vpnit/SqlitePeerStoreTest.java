package vpnit;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import vpnit.crypto.Keys;
import vpnit.proto.Cidr;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class SqlitePeerStoreTest {
    @TempDir
    Path dir;

    final byte[] alice = Keys.publicKey(Keys.generatePrivateKey());
    final byte[] bob = Keys.publicKey(Keys.generatePrivateKey());

    SqlitePeerStore store() throws Exception {
        Path conf = dir.resolve("server.conf");
        if (!Files.exists(conf)) Files.writeString(conf, "");
        return new SqlitePeerStore(dir.resolve("state").resolve("peers.db"), conf);
    }

    @Test
    void emptyUntilFirstAdd() throws Exception {
        SqlitePeerStore s = store();
        assertEquals(List.of(), s.peers(), "the daemon may start before any peer was added");
        assertFalse(Files.exists(s.path()));
        assertFalse(s.remove(alice));
    }

    @Test
    void addListRemoveWithHistory() throws Exception {
        SqlitePeerStore s = store();
        s.add("alice", alice, "10.99.0.2/32", 0);
        s.add("bob", bob, "10.99.0.3/32, 192.168.50.0/24", 25);

        List<Config.PeerConfig> peers = s.peers();
        assertEquals(2, peers.size());
        assertEquals("alice", peers.get(0).name());
        assertArrayEquals(alice, peers.get(0).publicKey());
        assertEquals(List.of(Cidr.parse("10.99.0.3/32"), Cidr.parse("192.168.50.0/24")), peers.get(1).allowedIps());
        assertEquals(25, peers.get(1).persistentKeepalive());

        assertTrue(s.remove(alice));
        assertFalse(s.remove(alice), "already revoked");
        assertEquals(1, s.peers().size(), "revoked peers are not active");

        List<PeerStore.Row> all = s.rows(true);
        assertEquals(2, all.size(), "but they stay in the history");
        assertNotNull(all.get(0).revokedAt());
        assertNotNull(all.get(0).createdAt());
        assertTrue(all.get(1).active());
    }

    @Test
    void namesAndKeysAreUniqueAmongActivePeers() throws Exception {
        SqlitePeerStore s = store();
        s.add("alice", alice, "10.99.0.2/32", 0);
        assertThrows(IllegalArgumentException.class, () -> s.add("alice", bob, "10.99.0.3/32", 0), "same name");
        assertThrows(IllegalArgumentException.class, () -> s.add("alice2", alice, "10.99.0.3/32", 0), "same key");

        s.remove(alice);
        s.add("alice", alice, "10.99.0.2/32", 0); // allowed again after revoking
        assertEquals(1, s.peers().size());
        assertEquals(2, s.rows(true).size());
    }

    @Test
    void newDatabaseIsNotWorldReadable() throws Exception {
        SqlitePeerStore s = store();
        s.add("alice", alice, "10.99.0.2/32", 0);
        // group-writable so the sign-up site (running as the vpnit group) can add devices; never world-readable
        assertEquals("rw-rw----", PosixFilePermissions.toString(Files.getPosixFilePermissions(s.path())));
        assertEquals("rwxrwx---", PosixFilePermissions.toString(Files.getPosixFilePermissions(s.path().getParent())));
    }

    @Test
    void ownerIsStored() throws Exception {
        SqlitePeerStore s = store();
        s.add("alice-laptop", alice, "10.99.0.2/32", 0, "sub-123", "alice@example.com");
        s.add("bob", bob, "10.99.0.3/32", 0);
        PeerStore.Row a = s.rows(false).stream().filter(r -> r.name().equals("alice-laptop")).findFirst().orElseThrow();
        assertEquals("sub-123", a.owner());
        assertEquals("alice@example.com", a.ownerEmail());
        PeerStore.Row b = s.rows(false).stream().filter(r -> r.name().equals("bob")).findFirst().orElseThrow();
        assertNull(b.owner());
    }

    @Test
    void upgradesVersion1Database() throws Exception {
        Path db = dir.resolve("state").resolve("peers.db");
        Files.createDirectories(db.getParent());
        try (java.sql.Connection c = java.sql.DriverManager.getConnection("jdbc:sqlite:" + db);
             java.sql.Statement st = c.createStatement()) {
            st.executeUpdate("""
                    CREATE TABLE peers (
                        id INTEGER PRIMARY KEY, name TEXT NOT NULL, public_key TEXT NOT NULL, allowed_ips TEXT NOT NULL,
                        persistent_keepalive INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, revoked_at TEXT)""");
            st.executeUpdate("INSERT INTO peers(name, public_key, allowed_ips, created_at) VALUES ('old', '"
                    + Keys.encode(alice) + "', '10.99.0.2/32', '2026-01-01T00:00:00Z')");
            st.executeUpdate("PRAGMA user_version = 1");
        }
        SqlitePeerStore s = store();
        // reading (what the daemon does, possibly read-only) works on the old schema without changing it
        assertEquals(1, s.peers().size());
        assertNull(s.rows(false).getFirst().owner());
        // the first write upgrades it
        s.add("new", bob, "10.99.0.3/32", 0, "sub-1", "b@example.com");
        assertEquals(2, s.rows(false).size());
        assertEquals("b@example.com", s.rows(false).stream().filter(r -> r.name().equals("new")).findFirst().orElseThrow().ownerEmail());
    }

    @Test
    void rejectsGarbageAllowedIps() throws Exception {
        SqlitePeerStore s = store();
        assertThrows(IllegalArgumentException.class, () -> s.add("x", alice, "not-an-ip", 0));
    }

    @Test
    void effectiveConfigMergesFileAndDatabase() throws Exception {
        Path conf = dir.resolve("server.conf");
        Files.writeString(conf, """
                [Interface]
                PrivateKey = %s
                Address = 10.99.0.1/24
                Database = state/peers.db

                [Peer]
                Name = legacy
                PublicKey = %s
                AllowedIPs = 10.99.0.9/32
                """.formatted(Keys.encode(Keys.generatePrivateKey()), Keys.encode(bob)));
        Config cfg = Config.load(conf);
        PeerStore store = PeerStore.forConfig(conf, cfg);
        assertInstanceOf(SqlitePeerStore.class, store);
        assertEquals(dir.resolve("state/peers.db"), ((SqlitePeerStore) store).path(), "relative to the config file");

        store.add("alice", alice, "10.99.0.2/32", 0);
        Config eff = PeerStore.effective(conf, cfg);
        assertEquals(List.of("legacy", "alice"), eff.peers().stream().map(Config.PeerConfig::name).toList());
        assertEquals("10.99.0.3", PeerAdmin.format(PeerAdmin.allocateAddress(eff)), "allocation sees both");
    }

    @Test
    void defaultDatabaseIsNamedAfterTheConfigInTheStateDirectory() throws Exception {
        Path conf = dir.resolve("server.conf");
        Files.writeString(conf, "[Interface]\nPrivateKey = " + Keys.encode(Keys.generatePrivateKey()) + "\nAddress = 10.99.0.1/24\n");
        Path db = PeerStore.databasePath(conf, Config.load(conf));
        assertEquals(PeerStore.stateDir().resolve("server.db"), db, "no Database line: <state dir>/server.db");
        assertInstanceOf(SqlitePeerStore.class, PeerStore.forConfig(conf, Config.load(conf)), "SQLite is always the store");
    }

    @Test
    void clientConfigsWithoutADatabaseStillWork() throws Exception {
        // A client's config has its server as a [Peer] and no database: `up` must not need one.
        Path conf = dir.resolve("client.conf");
        Files.writeString(conf, """
                [Interface]
                PrivateKey = %s
                Address = 10.99.0.2/24
                Database = no-such-dir/client.db

                [Peer]
                PublicKey = %s
                AllowedIPs = 10.99.0.0/24
                Endpoint = 203.0.113.7:51820
                """.formatted(Keys.encode(Keys.generatePrivateKey()), Keys.encode(bob)));
        Config eff = PeerStore.effective(conf, Config.load(conf));
        assertEquals(1, eff.peers().size());
        assertFalse(Files.exists(dir.resolve("no-such-dir")), "reading never creates the database");
    }
}
