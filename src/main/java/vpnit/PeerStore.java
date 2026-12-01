package vpnit;

import vpnit.crypto.Keys;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Where the server keeps its peers: [Peer] sections in the config file, or a SQLite database when the config sets
 * {@code Database = ...}. The running daemon only reads the store at startup; `vpnit peer add/remove` write to it and
 * then tell the daemon over the control socket.
 */
interface PeerStore {

    /** One stored peer, with history fields (null for the file store, which has no history). */
    record Row(String name, String publicKey, String allowedIps, int persistentKeepalive, String createdAt, String revokedAt) {
        boolean active() {
            return revokedAt == null;
        }
    }

    /** Active peers. */
    List<Config.PeerConfig> peers() throws IOException;

    /** Active peers, plus revoked ones if {@code includeRevoked} (the file store has none). */
    List<Row> rows(boolean includeRevoked) throws IOException;

    /** Stores a new peer. Throws IllegalArgumentException if the name or key is already in use. */
    void add(String name, byte[] publicKey, String allowedIps, int persistentKeepalive) throws IOException;

    /** Removes (the database: revokes) the peer with this key. Returns false if there was none. */
    boolean remove(byte[] publicKey) throws IOException;

    /** For messages, e.g. "/etc/vpnit/server.conf" or "database /var/lib/vpnit/peers.db". */
    String describe();

    /** The store a config file uses. A relative Database path is relative to the config file's directory. */
    static PeerStore forConfig(Path configFile, Config cfg) {
        String db = cfg.iface().database();
        if (db == null) return new FilePeerStore(configFile);
        Path p = Path.of(db);
        if (!p.isAbsolute()) p = configFile.toAbsolutePath().getParent().resolve(p);
        return new SqlitePeerStore(p, configFile);
    }

    /**
     * The config with every peer the server should know: [Peer] sections from the file, plus the database's peers if
     * one is configured. This is what `vpnit up` runs with.
     */
    static Config effective(Path configFile, Config cfg) throws IOException {
        if (cfg.iface().database() == null) return cfg;
        List<Config.PeerConfig> all = new ArrayList<>(cfg.peers());
        all.addAll(forConfig(configFile, cfg).peers());
        return cfg.withPeers(all);
    }

    /** [Peer] sections in the config file itself. */
    final class FilePeerStore implements PeerStore {
        private final Path file;

        FilePeerStore(Path file) {
            this.file = file;
        }

        @Override
        public List<Config.PeerConfig> peers() throws IOException {
            return Config.load(file).peers();
        }

        @Override
        public List<Row> rows(boolean includeRevoked) throws IOException {
            List<Row> out = new ArrayList<>();
            for (Config.PeerConfig p : peers()) {
                out.add(new Row(p.name(), Keys.encode(p.publicKey()), cidrs(p), p.persistentKeepalive(), null, null));
            }
            return out;
        }

        @Override
        public void add(String name, byte[] publicKey, String allowedIps, int persistentKeepalive) throws IOException {
            PeerAdmin.appendPeer(file, name, publicKey, allowedIps);
        }

        @Override
        public boolean remove(byte[] publicKey) throws IOException {
            return PeerAdmin.removePeer(file, publicKey);
        }

        @Override
        public String describe() {
            return file.toString();
        }
    }

    static String cidrs(Config.PeerConfig p) {
        return String.join(", ", p.allowedIps().stream().map(Object::toString).toList());
    }
}
