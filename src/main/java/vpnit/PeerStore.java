package vpnit;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Where the server keeps its peers: a SQLite database, by default {@code /var/lib/vpnit/<config name>.db}
 * (so /etc/vpnit/server.conf uses /var/lib/vpnit/server.db). {@code Database = ...} in [Interface] overrides the path,
 * and {@code VPNIT_STATE_DIR} the default directory.
 *
 * <p>The running daemon only reads the store at startup; `vpnit peer add/remove` and the portal write to it and then
 * tell the daemon over the control socket. Nothing writes [Peer] sections into config files any more: those are still
 * read (a client's config needs one for its server, and older server configs may have some), and
 * `vpnit peer import` moves a server config's sections into the database.
 */
interface PeerStore {

    /** One stored peer, with its history. {@code owner}/{@code ownerEmail}: who added it via the sign-up site, or null. */
    record Row(String name, String publicKey, String allowedIps, int persistentKeepalive, String createdAt, String revokedAt,
               String owner, String ownerEmail) {
        boolean active() {
            return revokedAt == null;
        }
    }

    /** Active peers. */
    List<Config.PeerConfig> peers() throws IOException;

    /** Active peers, plus revoked ones if {@code includeRevoked}. */
    List<Row> rows(boolean includeRevoked) throws IOException;

    /** Stores a new peer. Throws IllegalArgumentException if the name, key or address is already in use. */
    void add(String name, byte[] publicKey, String allowedIps, int persistentKeepalive, String owner, String ownerEmail)
            throws IOException;

    /** Stores a new peer added by an admin (no owner). */
    default void add(String name, byte[] publicKey, String allowedIps, int persistentKeepalive) throws IOException {
        add(name, publicKey, allowedIps, persistentKeepalive, null, null);
    }

    /** Revokes the peer with this key. Returns false if there was none. */
    boolean remove(byte[] publicKey) throws IOException;

    /** For messages, e.g. "database /var/lib/vpnit/server.db". */
    String describe();

    /** {@code $VPNIT_STATE_DIR}, or /var/lib/vpnit. */
    static Path stateDir() {
        String env = System.getenv("VPNIT_STATE_DIR");
        return Path.of(env != null && !env.isBlank() ? env : "/var/lib/vpnit");
    }

    /**
     * The database a config file uses: {@code Database = ...} if set (relative paths are relative to the config file's
     * directory), otherwise {@code <state dir>/<config file name without .conf>.db}.
     */
    static Path databasePath(Path configFile, Config cfg) {
        String db = cfg.iface().database();
        if (db != null) {
            Path p = Path.of(db);
            return p.isAbsolute() ? p : configFile.toAbsolutePath().getParent().resolve(p);
        }
        String n = configFile.getFileName().toString();
        return stateDir().resolve((n.endsWith(".conf") ? n.substring(0, n.length() - 5) : n) + ".db");
    }

    static PeerStore forConfig(Path configFile, Config cfg) {
        return new SqlitePeerStore(databasePath(configFile, cfg), configFile);
    }

    /**
     * The config with every peer the server should know: [Peer] sections from the file (if any) plus the database's
     * peers. This is what `vpnit up` runs with. A database that doesn't exist yet simply has no peers.
     */
    static Config effective(Path configFile, Config cfg) throws IOException {
        List<Config.PeerConfig> fromDb = forConfig(configFile, cfg).peers();
        if (fromDb.isEmpty()) return cfg;
        List<Config.PeerConfig> all = new ArrayList<>(cfg.peers());
        all.addAll(fromDb);
        return cfg.withPeers(all);
    }

    static String cidrs(Config.PeerConfig p) {
        return String.join(", ", p.allowedIps().stream().map(Object::toString).toList());
    }
}
