package vpnit;

import org.sqlite.SQLiteConfig;
import org.sqlite.SQLiteErrorCode;
import org.sqlite.SQLiteException;
import vpnit.crypto.Keys;
import vpnit.proto.Cidr;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.GroupPrincipal;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;

/**
 * Peers in a SQLite database. Only public keys are stored, never private ones.
 *
 * <pre>
 * peers(id, name, public_key, allowed_ips, persistent_keepalive, created_at, revoked_at)
 * </pre>
 * Removing a peer sets {@code revoked_at} instead of deleting the row, so there is a history of who had access when.
 * Name and key are unique among active (non-revoked) peers, so a name can be reused after revoking.
 *
 * <p>The daemon opens the file read-only, and only at startup: all writes come from the `vpnit` command run as root.
 * The default rollback journal (not WAL) keeps it that way: WAL readers need write access to a shared-memory file.
 */
final class SqlitePeerStore implements PeerStore {
    private static final int SCHEMA_VERSION = 1;

    private final Path db;
    /** New database files copy this file's group (the config's, e.g. vpnit), so the service can read them. */
    private final Path groupFrom;

    SqlitePeerStore(Path db, Path groupFrom) {
        this.db = db;
        this.groupFrom = groupFrom;
    }

    Path path() {
        return db;
    }

    @Override
    public String describe() {
        return "database " + db;
    }

    // =====================================================================================================
    // Reads
    // =====================================================================================================

    @Override
    public List<Config.PeerConfig> peers() throws IOException {
        List<Config.PeerConfig> out = new ArrayList<>();
        for (Row r : rows(false)) {
            List<Cidr> allowed = new ArrayList<>();
            for (String c : r.allowedIps().split(",")) {
                if (!c.isBlank()) allowed.add(Cidr.parse(c));
            }
            out.add(new Config.PeerConfig(Keys.decode(r.publicKey()), allowed, null, r.persistentKeepalive(), r.name()));
        }
        return out;
    }

    @Override
    public List<Row> rows(boolean includeRevoked) throws IOException {
        if (!Files.exists(db)) return List.of(); // nothing added yet
        String sql = "SELECT name, public_key, allowed_ips, persistent_keepalive, created_at, revoked_at FROM peers"
                + (includeRevoked ? "" : " WHERE revoked_at IS NULL") + " ORDER BY id";
        try (Connection c = open(false); Statement st = c.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            List<Row> out = new ArrayList<>();
            while (rs.next()) {
                out.add(new Row(rs.getString(1), rs.getString(2), rs.getString(3), rs.getInt(4), rs.getString(5), rs.getString(6)));
            }
            return out;
        } catch (SQLException e) {
            throw new IOException("reading " + db + ": " + e.getMessage(), e);
        }
    }

    // =====================================================================================================
    // Writes (from the `vpnit` command)
    // =====================================================================================================

    @Override
    public void add(String name, byte[] publicKey, String allowedIps, int persistentKeepalive) throws IOException {
        for (String c : allowedIps.split(",")) Cidr.parse(c); // never store something `up` couldn't parse
        try (Connection c = open(true);
             PreparedStatement ps = c.prepareStatement(
                     "INSERT INTO peers(name, public_key, allowed_ips, persistent_keepalive, created_at) VALUES (?,?,?,?,?)")) {
            ps.setString(1, name);
            ps.setString(2, Keys.encode(publicKey));
            ps.setString(3, allowedIps.replace(" ", ""));
            ps.setInt(4, persistentKeepalive);
            ps.setString(5, now());
            ps.executeUpdate();
        } catch (SQLiteException e) {
            if (e.getResultCode() == SQLiteErrorCode.SQLITE_CONSTRAINT_UNIQUE) {
                throw new IllegalArgumentException("a peer with that name, public key or address already exists; try again");
            }
            throw new IOException("writing " + db + ": " + e.getMessage(), e);
        } catch (SQLException e) {
            throw new IOException("writing " + db + ": " + e.getMessage(), e);
        }
    }

    @Override
    public boolean remove(byte[] publicKey) throws IOException {
        if (!Files.exists(db)) return false;
        try (Connection c = open(true);
             PreparedStatement ps = c.prepareStatement(
                     "UPDATE peers SET revoked_at = ? WHERE public_key = ? AND revoked_at IS NULL")) {
            ps.setString(1, now());
            ps.setString(2, Keys.encode(publicKey));
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            throw new IOException("writing " + db + ": " + e.getMessage(), e);
        }
    }

    // =====================================================================================================
    // Connection and schema
    // =====================================================================================================

    private Connection open(boolean write) throws SQLException, IOException {
        boolean created = false;
        if (write && !Files.exists(db)) {
            createParentDirectory();
            created = true;
        }
        SQLiteConfig cfg = new SQLiteConfig();
        cfg.setBusyTimeout(5000); // wait for another writer instead of failing at once
        cfg.setReadOnly(!write);
        // Use the driver directly: no DriverManager/ServiceLoader lookup, which keeps the native image simple.
        Connection c = new org.sqlite.JDBC().connect("jdbc:sqlite:" + db, cfg.toProperties());
        if (c == null) throw new SQLException("SQLite driver refused " + db);
        try {
            int version;
            try (Statement st = c.createStatement(); ResultSet rs = st.executeQuery("PRAGMA user_version")) {
                version = rs.next() ? rs.getInt(1) : 0;
            }
            if (version > SCHEMA_VERSION) {
                throw new SQLException(db + " was created by a newer vpnit (schema " + version + "); upgrade vpnit");
            }
            if (version < SCHEMA_VERSION) {
                if (!write) throw new SQLException(db + " has no peers table yet");
                migrate(c);
            }
        } catch (SQLException | RuntimeException e) {
            c.close();
            throw e;
        }
        if (created) restrictNewFile();
        return c;
    }

    private static void migrate(Connection c) throws SQLException {
        try (Statement st = c.createStatement()) {
            st.executeUpdate("""
                    CREATE TABLE IF NOT EXISTS peers (
                        id                   INTEGER PRIMARY KEY,
                        name                 TEXT    NOT NULL,
                        public_key           TEXT    NOT NULL,
                        allowed_ips          TEXT    NOT NULL,
                        persistent_keepalive INTEGER NOT NULL DEFAULT 0,
                        created_at           TEXT    NOT NULL,
                        revoked_at           TEXT
                    )""");
            st.executeUpdate("CREATE UNIQUE INDEX IF NOT EXISTS peers_active_name ON peers(name) WHERE revoked_at IS NULL");
            st.executeUpdate("CREATE UNIQUE INDEX IF NOT EXISTS peers_active_key ON peers(public_key) WHERE revoked_at IS NULL");
            // Two admins adding at once (CLI and portal) can't hand out the same address.
            st.executeUpdate("CREATE UNIQUE INDEX IF NOT EXISTS peers_active_ips ON peers(allowed_ips) WHERE revoked_at IS NULL");
            st.executeUpdate("PRAGMA user_version = " + SCHEMA_VERSION);
        }
    }

    private void createParentDirectory() throws IOException {
        Path dir = db.toAbsolutePath().getParent();
        if (Files.isDirectory(dir)) return;
        Files.createDirectories(dir, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwxr-x---")));
        copyGroup(dir);
    }

    /** New database: owner read/write, group read (the service), nobody else. Names are a little personal. */
    private void restrictNewFile() {
        try {
            Files.setPosixFilePermissions(db, PosixFilePermissions.fromString("rw-r-----"));
            copyGroup(db);
        } catch (IOException e) {
            Log.warn("could not set permissions on %s: %s", db, e.getMessage());
        }
    }

    private void copyGroup(Path target) {
        try {
            PosixFileAttributeView from = Files.getFileAttributeView(groupFrom, PosixFileAttributeView.class);
            if (from == null || !Files.exists(groupFrom)) return;
            GroupPrincipal g = from.readAttributes().group();
            Files.getFileAttributeView(target, PosixFileAttributeView.class).setGroup(g);
        } catch (IOException e) {
            Log.debug("could not copy group to %s: %s", target, e.getMessage());
        }
    }

    private static String now() {
        return Instant.now().truncatedTo(ChronoUnit.SECONDS).toString();
    }
}
