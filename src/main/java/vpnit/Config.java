package vpnit;

import vpnit.crypto.Keys;
import vpnit.proto.Cidr;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * WireGuard-style config file:
 *
 * <pre>
 * [Interface]
 * PrivateKey = &lt;base64&gt;
 * Address = 10.99.0.1/24          # one or more, comma separated
 * ListenPort = 51820              # optional; omit on clients for a random port
 * MTU = 1420                      # optional
 * Name = vpnit0                   # optional TUN interface name
 * PublicEndpoint = 203.0.113.7:51820  # optional; server only: the address put into invite codes
 * Database = /var/lib/vpnit/server.db  # optional; where `vpnit peer add` keeps peers (SQLite). Default:
 *                                     # /var/lib/vpnit/<config file name>.db
 *
 * [Peer]                          # a client's config has one (its server); servers keep peers in the database
 * Name = alice                    # optional label, used by `vpnit peer`
 * PublicKey = &lt;base64&gt;
 * AllowedIPs = 10.99.0.2/32       # inner IPs this peer may use / that are routed to it
 * Endpoint = vpn.example.com:51820   # optional; required on the side that connects first
 * PersistentKeepalive = 25        # optional, seconds; keeps NAT mappings alive
 * </pre>
 */
public record Config(Interface iface, List<PeerConfig> peers) {

    /** @param database path of the SQLite peer database, or null for the default (see PeerStore.databasePath) */
    public record Interface(byte[] privateKey, List<String> addresses, int listenPort, int mtu, String name,
                            String publicEndpoint, String database) {}

    /** @param name optional label (null if none) */
    public record PeerConfig(byte[] publicKey, List<Cidr> allowedIps, String endpoint, int persistentKeepalive, String name) {
        public PeerConfig(byte[] publicKey, List<Cidr> allowedIps, String endpoint, int persistentKeepalive) {
            this(publicKey, allowedIps, endpoint, persistentKeepalive, null);
        }
    }

    public static Config load(Path path) throws IOException {
        return parse(Files.readString(path));
    }

    public static Config parse(String text) {
        Builder b = new Builder();
        String section = null;
        int lineNo = 0;
        for (String raw : text.split("\n", -1)) {
            lineNo++;
            String line = stripComment(raw).trim();
            if (line.isEmpty()) continue;
            try {
                if (line.startsWith("[") && line.endsWith("]")) {
                    section = line.substring(1, line.length() - 1).trim().toLowerCase(Locale.ROOT);
                    switch (section) {
                        case "interface" -> {
                            if (b.sawInterface) throw new IllegalArgumentException("duplicate [Interface]");
                            b.sawInterface = true;
                        }
                        case "peer" -> b.peers.add(new PeerBuilder());
                        default -> throw new IllegalArgumentException("unknown section [" + section + "]");
                    }
                    continue;
                }
                int eq = line.indexOf('=');
                if (eq < 0) throw new IllegalArgumentException("expected key = value");
                String key = line.substring(0, eq).trim().toLowerCase(Locale.ROOT);
                String value = line.substring(eq + 1).trim();
                if (section == null) throw new IllegalArgumentException("key outside of a section");
                if (section.equals("interface")) b.set(key, value);
                else b.peers.getLast().set(key, value);
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("config line " + lineNo + ": " + e.getMessage(), e);
            }
        }
        return b.build();
    }

    private static String stripComment(String line) {
        int i = line.indexOf('#');
        return i < 0 ? line : line.substring(0, i);
    }

    private static List<String> list(String v) {
        List<String> out = new ArrayList<>();
        for (String s : v.split(",")) {
            if (!s.isBlank()) out.add(s.trim());
        }
        return out;
    }

    private static final class Builder {
        boolean sawInterface;
        byte[] privateKey;
        final List<String> addresses = new ArrayList<>();
        int listenPort = 0;
        int mtu = 1420;
        String name = "vpnit0";
        String publicEndpoint;
        String database;
        final List<PeerBuilder> peers = new ArrayList<>();

        void set(String key, String v) {
            switch (key) {
                case "privatekey" -> privateKey = Keys.decode(v);
                case "address" -> {
                    for (String a : list(v)) {
                        if (!a.contains("/")) throw new IllegalArgumentException("Address needs a prefix, e.g. 10.99.0.1/24");
                        Cidr.parse(a); // validate
                        addresses.add(a);
                    }
                }
                case "listenport" -> listenPort = port(v);
                case "mtu" -> {
                    mtu = Integer.parseInt(v);
                    if (mtu < 576 || mtu > 65535) throw new IllegalArgumentException("MTU out of range");
                }
                case "name" -> name = v;
                case "publicendpoint" -> {
                    Main.parseHostPortUnresolved(v);
                    publicEndpoint = v;
                }
                case "database" -> {
                    if (v.isBlank()) throw new IllegalArgumentException("Database needs a file path");
                    database = v;
                }
                default -> throw new IllegalArgumentException("unknown [Interface] key: " + key);
            }
        }

        Config build() {
            if (!sawInterface) throw new IllegalArgumentException("missing [Interface] section");
            if (privateKey == null) throw new IllegalArgumentException("[Interface] needs PrivateKey");
            List<PeerConfig> ps = new ArrayList<>();
            for (int i = 0; i < peers.size(); i++) {
                try {
                    ps.add(peers.get(i).build());
                } catch (IllegalArgumentException e) {
                    throw new IllegalArgumentException("[Peer] #" + (i + 1) + ": " + e.getMessage(), e);
                }
            }
            return new Config(new Interface(privateKey, List.copyOf(addresses), listenPort, mtu, name, publicEndpoint, database),
                    List.copyOf(ps));
        }
    }

    private static final class PeerBuilder {
        byte[] publicKey;
        final List<Cidr> allowedIps = new ArrayList<>();
        String endpoint;
        int keepalive;
        String name;

        void set(String key, String v) {
            switch (key) {
                case "name" -> name = v;
                case "publickey" -> publicKey = Keys.decode(v);
                case "allowedips" -> list(v).forEach(s -> allowedIps.add(Cidr.parse(s)));
                case "endpoint" -> {
                    Main.parseHostPortUnresolved(v); // validate syntax now; resolve DNS at startup
                    endpoint = v;
                }
                case "persistentkeepalive" -> {
                    keepalive = Integer.parseInt(v);
                    if (keepalive < 0 || keepalive > 65535) throw new IllegalArgumentException("PersistentKeepalive out of range");
                }
                default -> throw new IllegalArgumentException("unknown [Peer] key: " + key);
            }
        }

        PeerConfig build() {
            if (publicKey == null) throw new IllegalArgumentException("missing PublicKey");
            return new PeerConfig(publicKey, List.copyOf(allowedIps), endpoint, keepalive, name);
        }
    }

    /** The same config with a different peer list (used to merge in peers from the database). */
    public Config withPeers(List<PeerConfig> newPeers) {
        return new Config(iface, List.copyOf(newPeers));
    }

    private static int port(String v) {
        int p = Integer.parseInt(v);
        if (p < 0 || p > 65535) throw new IllegalArgumentException("port out of range");
        return p;
    }
}
