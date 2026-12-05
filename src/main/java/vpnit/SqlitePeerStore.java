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
 * peers(id, name, public_key, allowed_ips, persistent_keepalive, created_at, revoked_at, owner, owner_email)
 * </pre>
 * {@code owner} is the identity-provider subject (Cognito {@code sub}) of the person who added the device through the
 * sign-up site, or null for peers added by an admin.
 * Removing a peer sets {@code revoked_at} instead of deleting the row, so there is a history of who had access when.
 * Name and key are unique among active (non-revoked) peers, so a name can be reused after revoking.
 *
 * <p>The VPN daemon opens the file read-only, and only at startup. Writes come from the `vpnit` command (root) and the
 * sign-up site (`vpnit web`, running as the vpnit user), so new files are group-writable (0660, directory 0770).
 * The default rollback journal (not WAL) keeps read-only access simple: WAL readers need a writable shared-memory file.
 * Reads cope with every older schema, so a daemon upgraded before its database still starts; writes migrate.
 */
final class SqlitePeerStore implements PeerStore {
    /** 1: initial. 2: owner, owner_email. */
    private static final int SCHEMA_VERSION = 2;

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
        try (Connection c = open(false)) {
            int version = version(c);
            if (version == 0) return List.of(); // an empty file: nothing added yet
            String owner = version >= 2 ? "owner, owner_email" : "NULL, NULL";
            String sql = "SELECT name, public_key, allowed_ips, persistent_keepalive, created_at, revoked_at, " + owner
                    + " FROM peers" + (includeRevoked ? "" : " WHERE revoked_at IS NULL") + " ORDER BY id";
            try (Statement st = c.createStatement(); ResultSet rs = st.executeQuery(sql)) {
                List<Row> out = new ArrayList<>();
                while (rs.next()) {
                    out.add(new Row(rs.getString(1), rs.getString(2), rs.getString(3), rs.getInt(4), rs.getString(5),
                            rs.getString(6), rs.getString(7), rs.getString(8)));
                }
                return out;
            }
        } catch (SQLException e) {
            throw new IOException("reading " + db + ": " + e.getMessage(), e);
        }
    }

    // =====================================================================================================
    // Writes (from the `vpnit` command)
    // =====================================================================================================

    @Override
    public void add(String name, byte[] publicKey, String allowedIps, int persistentKeepalive, String owner, String ownerEmail)
            throws IOException {
        for (String c : allowedIps.split(",")) Cidr.parse(c); // never store something `up` couldn't parse
        try (Connection c = open(true);
             PreparedStatement ps = c.prepareStatement("INSERT INTO peers(name, public_key, allowed_ips, persistent_keepalive,"
                     + " created_at, owner, owner_email) VALUES (?,?,?,?,?,?,?)")) {
            ps.setString(1, name);
            ps.setString(2, Keys.encode(publicKey));
            ps.setString(3, allowedIps.replace(" ", ""));
            ps.setInt(4, persistentKeepalive);
            ps.setString(5, now());
            ps.setString(6, owner);
            ps.setString(7, ownerEmail);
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
            int version = version(c);
            if (version > SCHEMA_VERSION) {
                throw new SQLException(db + " was created by a newer vpnit (schema " + version + "); upgrade vpnit");
            }
            if (version < SCHEMA_VERSION && write) migrate(c, version);
        } catch (SQLException | RuntimeException e) {
            c.close();
            throw e;
        }
        if (created) restrictNewFile();
        return c;
    }

    private static int version(Connection c) throws SQLException {
        try (Statement st = c.createStatement(); ResultSet rs = st.executeQuery("PRAGMA user_version")) {
            return rs.next() ? rs.getInt(1) : 0;
        }
    }

    private static void migrate(Connection c, int from) throws SQLException {
        try (Statement st = c.createStatement()) {
            if (from == 1) {
                st.executeUpdate("ALTER TABLE peers ADD COLUMN owner TEXT");
                st.executeUpdate("ALTER TABLE peers ADD COLUMN owner_email TEXT");
                st.executeUpdate("PRAGMA user_version = " + SCHEMA_VERSION);
                return;
            }
            st.executeUpdate("""
                    CREATE TABLE IF NOT EXISTS peers (
                        id                   INTEGER PRIMARY KEY,
                        name                 TEXT    NOT NULL,
                        public_key           TEXT    NOT NULL,
                        allowed_ips          TEXT    NOT NULL,
                        persistent_keepalive INTEGER NOT NULL DEFAULT 0,
                        created_at           TEXT    NOT NULL,
                        revoked_at           TEXT,
                        owner                TEXT,
                        owner_email          TEXT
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
        Files.createDirectories(dir, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwxrwx---")));
        Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwxrwx---")); // the umask drops group write
        copyGroup(dir);
    }

    /** New database: owner and group (the vpnit services) read/write, nobody else. Names and emails are personal. */
    private void restrictNewFile() {
        try {
            Files.setPosixFilePermissions(db, PosixFilePermissions.fromString("rw-rw----"));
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
