package vpnit;

import vpnit.crypto.Keys;
import vpnit.engine.PlainTunnel;

import vpnit.sys.NetConfig;
import vpnit.sys.TunDevice;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetSocketAddress;
import java.nio.channels.DatagramChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public final class Main {
    private Main() {}

    static final Path DEFAULT_SERVER_CONFIG = Path.of("/etc/vpnit/server.conf");
    static final Path DEFAULT_CLIENT_CONFIG = Path.of("/etc/vpnit/client.conf");

    public static void main(String[] argv) throws Exception {
        List<String> args = new ArrayList<>(List.of(argv));
        if (args.remove("-v") | args.remove("--verbose")) Log.setDebug(true);
        if (args.isEmpty()) {
            usage();
            System.exit(2);
        }
        String cmd = args.removeFirst();
        try {
            switch (cmd) {
                case "genkey" -> System.out.println(Keys.encode(Keys.generatePrivateKey()));
                case "pubkey" -> pubkey();
                case "up" -> {
                    if (args.size() != 1) usageExit();
                    up(Path.of(args.getFirst()));
                }
                case "status" -> status(args);
                case "peer" -> peer(args);
                case "join" -> join(args);
                case "ui" -> ui(args);
                case "portal" -> portal(args);
                case "web" -> web(args);
                case "oidc-check" -> oidcCheck(args);
                case "selftest" -> System.exit(SelfTest.run());
                case "plain" -> plain(args);
                default -> usageExit();
            }
        } catch (IllegalArgumentException e) {
            // Bad input from the user: a one-line message is more useful than a stack trace.
            System.err.println("vpnit: " + e.getMessage());
            System.exit(1);
        }
    }

    private static void usageExit() {
        usage();
        System.exit(2);
    }

    private static void usage() {
        System.err.println("""
                usage:
                  vpnit genkey                 print a new private key
                  vpnit pubkey < private.key   print the public key for a private key read from stdin
                  vpnit up <config-file>       create the interface and run the VPN (needs CAP_NET_ADMIN)
                  vpnit status [ifname]        show peers, handshakes and traffic of running interfaces
                  vpnit selftest               check crypto and protocol in-process (no root needed)

                server:
                  vpnit peer add <name> [--pubkey KEY] [--endpoint HOST:PORT] [--config FILE]
                                               add a client (live, no restart) and print its invite code
                  vpnit peer list [--all] [--config FILE]
                                               --all also shows removed peers
                  vpnit peer remove <name|public-key> [--config FILE]
                  vpnit peer remove --owner <email> [--config FILE]
                                               remove every device a sign-up user added
                  vpnit peer import [--config FILE]
                                               move old [Peer] sections from the config into the database
                  vpnit portal [--listen HOST:PORT] [--allow NAME[,NAME]] [--config FILE]
                                               admin web page: list and add clients. Listens on the VPN
                                               address (e.g. 10.99.0.1:8080) unless --listen is given
                  vpnit web [--config /etc/vpnit/web.conf]
                                               the public sign-up site (Cognito sign-in, users add their devices)
                  vpnit oidc-check <issuer-url>
                                               check that the identity provider's discovery document and keys load
                                               (--config defaults to /etc/vpnit/server.conf; peers are kept
                                               in /var/lib/vpnit/<config name>.db unless Database = is set)

                client:
                  vpnit ui [--port 7777] [--config FILE]
                                               web page on 127.0.0.1 to set up, connect and disconnect
                  vpnit join <invite> [--full] [--config FILE]
                                               write the client config from an invite code
                                               (--config defaults to /etc/vpnit/client.conf)

                debugging:
                  vpnit plain <ifname> <address/prefix> <listenPort> <peerHost:peerPort>
                                               UNENCRYPTED tunnel

                options:
                  -v, --verbose    debug logging (or VPNIT_DEBUG=1)
                """);
    }

    /** Positional arguments plus --name value / --flag options. */
    private record Args(List<String> positional, Map<String, String> options) {
        static Args parse(List<String> raw, String... flags) {
            List<String> pos = new ArrayList<>();
            Map<String, String> opts = new HashMap<>();
            List<String> flagList = List.of(flags);
            for (int i = 0; i < raw.size(); i++) {
                String a = raw.get(i);
                if (a.startsWith("--")) {
                    String name = a.substring(2);
                    if (flagList.contains(name)) {
                        opts.put(name, "true");
                    } else {
                        if (i + 1 >= raw.size()) throw new IllegalArgumentException(a + " needs a value");
                        opts.put(name, raw.get(++i));
                    }
                } else {
                    pos.add(a);
                }
            }
            return new Args(pos, opts);
        }

        Path path(String option, Path def) {
            return options.containsKey(option) ? Path.of(options.get(option)) : def;
        }
    }

    private static void pubkey() throws Exception {
        String line = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.US_ASCII)).readLine();
        if (line == null) throw new IllegalArgumentException("expected a private key on stdin");
        System.out.println(Keys.encode(Keys.publicKey(Keys.decode(line))));
    }

    private static void up(Path configFile) throws Exception {
        Tunnel t = Tunnel.start(PeerStore.effective(configFile, Config.load(configFile)));
        Runtime.getRuntime().addShutdownHook(new Thread(t::close, "shutdown"));
        t.awaitStop();
    }

    private static void status(List<String> args) throws Exception {
        List<Path> sockets = args.isEmpty()
                ? ControlSocket.listSockets()
                : List.of(ControlSocket.socketPath(args.getFirst()));
        if (sockets.isEmpty()) {
            System.err.println("no running vpnit interfaces found in " + ControlSocket.runDir());
            System.exit(1);
        }
        boolean first = true;
        for (Path s : sockets) {
            if (!first) System.out.println();
            first = false;
            try {
                System.out.print(ControlSocket.query(s, "status"));
            } catch (IOException e) {
                System.err.println(s + ": cannot connect (" + e.getMessage() + "); is it running, and are you root?");
            }
        }
    }

    // =====================================================================================================
    // Server: vpnit peer add | list | remove
    // =====================================================================================================

    private static void peer(List<String> raw) throws Exception {
        if (raw.isEmpty()) usageExit();
        String sub = raw.removeFirst();
        Args a = Args.parse(raw, "all");
        Path file = a.path("config", DEFAULT_SERVER_CONFIG);
        Config fileCfg = Config.load(file);
        PeerStore store = PeerStore.forConfig(file, fileCfg);
        Config cfg = PeerStore.effective(file, fileCfg); // file peers + database peers
        Path socket = ControlSocket.socketPath(cfg.iface().name());
        switch (sub) {
            case "add" -> peerAdd(a, file);
            case "list" -> peerList(a, file, store);
            case "remove", "rm" -> peerRemove(a, file, store, cfg, socket);
            case "import" -> peerImport(file, fileCfg, store);
            default -> usageExit();
        }
    }

    private static void peerAdd(Args a, Path file) throws Exception {
        if (a.positional().size() != 1) throw new IllegalArgumentException("usage: vpnit peer add <name> [--pubkey KEY]");
        ServerAdmin.Added r = ServerAdmin.add(file, a.positional().getFirst(), a.options().get("pubkey"), a.options().get("endpoint"));
        String name = r.name();
        System.out.println("Added peer " + name + " with address " + r.address() + " (saved to " + r.savedTo() + ")");
        System.out.println(r.status());
        System.out.println();
        if (r.secretInvite()) {
            System.out.println("Invite code for " + name + ". It contains " + name + "'s private key, so send it privately");
            System.out.println("(not in a public channel), and only once:");
        } else {
            System.out.println("Invite code for " + name + " (no private key inside; " + name + " uses their own key):");
        }
        System.out.println();
        System.out.println("  " + r.invite().encode());
        System.out.println();
        System.out.println("On " + name + "'s machine: run `sudo vpnit ui` and paste it, or `sudo vpnit join <invite>`.");
    }

    private static void peerList(Args a, Path file, PeerStore store) throws IOException {
        ServerAdmin.Listing l = ServerAdmin.list(file);
        String fmt = "%-20s %-16s %-22s %-14s %10s %10s  %s%n";
        System.out.printf(fmt, "NAME", "ADDRESS", "ENDPOINT", "HANDSHAKE", "RECEIVED", "SENT", "OWNER");
        for (ServerAdmin.Client c : l.clients()) {
            Long hs = c.handshakeSecondsAgo();
            System.out.printf(fmt, c.name(), c.address(), c.endpoint() == null ? "-" : c.endpoint(),
                    hs == null ? "-" : hs < 0 ? "never" : hs + "s ago",
                    c.rxBytes() == null ? "-" : bytes(c.rxBytes()), c.txBytes() == null ? "-" : bytes(c.txBytes()),
                    c.ownerEmail() == null ? "-" : c.ownerEmail());
        }
        if (l.clients().isEmpty()) System.out.println("(no peers yet: vpnit peer add <name>)");
        if (!l.serverRunning()) System.out.println("\n(server not reachable: showing stored peers only; is it running, and are you root?)");

        if (a.options().containsKey("all")) {
            List<PeerStore.Row> rows = store.rows(true);
            System.out.println();
            System.out.println("History (" + store.describe() + "):");
            String hf = "%-14s %-18s %-22s %-22s%n";
            System.out.printf(hf, "NAME", "ALLOWED IPS", "ADDED", "REMOVED");
            for (PeerStore.Row r : rows) {
                System.out.printf(hf, r.name() == null ? r.publicKey().substring(0, 8) + "…" : r.name(), r.allowedIps(),
                        r.createdAt() == null ? "-" : r.createdAt(), r.revokedAt() == null ? "-" : r.revokedAt());
            }
        }
    }

    private static void peerRemove(Args a, Path file, PeerStore store, Config cfg, Path socket) throws Exception {
        if (a.options().containsKey("owner")) {
            List<String> removed = ServerAdmin.removeAllOf(file, a.options().get("owner"));
            System.out.println(removed.isEmpty() ? "No devices belong to " + a.options().get("owner")
                    : "Removed " + removed.size() + " device(s) of " + a.options().get("owner") + ": " + String.join(", ", removed));
            return;
        }
        if (a.positional().size() != 1) throw new IllegalArgumentException("usage: vpnit peer remove <name|public-key>");
        Config.PeerConfig p = PeerAdmin.findPeer(cfg, a.positional().getFirst());
        if (p == null) throw new IllegalArgumentException("no peer named " + a.positional().getFirst());
        // A peer may live in the database or, from before the switch, as a [Peer] section in the file.
        String where;
        if (store.remove(p.publicKey())) {
            where = store.describe();
        } else if (PeerAdmin.removePeer(file, p.publicKey())) {
            where = file.toString();
        } else {
            throw new IllegalStateException("peer found but could not be removed");
        }
        System.out.println("Removed " + (p.name() != null ? p.name() : Keys.encode(p.publicKey())) + " from " + where);
        System.out.println(ServerAdmin.tellDaemon(socket, "remove-peer " + Keys.encode(p.publicKey())));
    }

    /** Moves the config file's [Peer] sections into the database. The running server already knows them. */
    private static void peerImport(Path file, Config fileCfg, PeerStore store) throws Exception {
        if (fileCfg.peers().isEmpty()) {
            System.out.println("Nothing to import: " + file + " has no [Peer] sections.");
            return;
        }
        int n = 0;
        for (Config.PeerConfig p : fileCfg.peers()) {
            if (p.endpoint() != null) {
                throw new IllegalArgumentException("peer " + (p.name() != null ? p.name() : Keys.shortId(p.publicKey()))
                        + " has an Endpoint; the database is for server-side peers only, so leave it in the file");
            }
            String name = p.name() != null ? p.name() : "peer-" + Keys.shortId(p.publicKey()).replaceAll("[^A-Za-z0-9]", "x");
            store.add(name, p.publicKey(), PeerStore.cidrs(p), p.persistentKeepalive());
            PeerAdmin.removePeer(file, p.publicKey()); // one at a time, so a failure part-way loses nothing
            System.out.println("  imported " + name);
            n++;
        }
        System.out.println("Moved " + n + " peer(s) from " + file + " to " + store.describe() + ". No restart needed.");
    }

    private static String bytes(long b) {
        if (b < 1024) return b + " B";
        if (b < 1024 * 1024) return String.format("%.1f KiB", b / 1024.0);
        if (b < 1024L * 1024 * 1024) return String.format("%.1f MiB", b / 1048576.0);
        return String.format("%.2f GiB", b / 1073741824.0);
    }

    // =====================================================================================================
    // Client: vpnit join | ui
    // =====================================================================================================

    private static void join(List<String> raw) throws Exception {
        Args a = Args.parse(raw, "full");
        if (a.positional().size() != 1) throw new IllegalArgumentException("usage: vpnit join <invite> [--full] [--config FILE]");
        Path file = a.path("config", DEFAULT_CLIENT_CONFIG);
        ClientSetup.Result r = ClientSetup.fromInvite(file, Invite.decode(a.positional().getFirst()),
                a.options().containsKey("full"));
        System.out.println("Wrote " + file + " (" + (a.options().containsKey("full") ? "all traffic through the VPN" : "VPN network only") + ")");
        System.out.println("Your public key: " + r.publicKey());
        System.out.println("Connect with: sudo vpnit up " + file + "   (or sudo systemctl enable --now vpnit@client)");
    }

    private static void ui(List<String> raw) throws Exception {
        Args a = Args.parse(raw);
        int port = Integer.parseInt(a.options().getOrDefault("port", "7777"));
        UiServer server = UiServer.start(a.path("config", DEFAULT_CLIENT_CONFIG), port, Tunnel::start);
        Runtime.getRuntime().addShutdownHook(new Thread(server::close, "shutdown"));
        System.out.println();
        System.out.println("  vpnit is running at:  " + server.url());
        System.out.println();
        System.out.println("  Open that link in your browser (it includes a one-time access token).");
        System.out.println("  Press Ctrl+C to stop; this also disconnects the VPN.");
        System.out.println();
        server.awaitStop();
    }

    private static void portal(List<String> raw) throws Exception {
        Args a = Args.parse(raw);
        List<String> allow = a.options().containsKey("allow")
                ? List.of(a.options().get("allow").split(",")).stream().map(String::strip).filter(x -> !x.isEmpty()).toList()
                : List.of();
        PortalServer server = PortalServer.start(a.path("config", DEFAULT_SERVER_CONFIG), a.options().get("listen"), allow);
        Runtime.getRuntime().addShutdownHook(new Thread(server::close, "shutdown"));
        System.out.println();
        System.out.println("  vpnit portal is running at:  " + server.url());
        System.out.println();
        System.out.println("  Open it in a browser on a machine connected to this VPN (the link includes a one-time token).");
        System.out.println(allow.isEmpty()
                ? "  Any VPN client with the link can use it; restrict it with --allow <client-name>."
                : "  Only these clients may use it: " + String.join(", ", allow));
        System.out.println("  Press Ctrl+C to stop.");
        System.out.println();
        server.awaitStop();
    }

    private static void web(List<String> raw) throws Exception {
        Args a = Args.parse(raw);
        WebConfig cfg = WebConfig.load(a.path("config", Path.of("/etc/vpnit/web.conf")));
        Config.load(cfg.serverConfig()); // fail now, not at the first sign-up, if the VPN config can't be read
        Oidc oidc = new Oidc(cfg.issuer(), cfg.clientId(), cfg.clientSecret(), httpClient(), java.time.Instant::now);
        int keys = checkProvider(oidc, cfg.issuer()).size(); // fail fast on a wrong Issuer or a user pool without a domain
        JoinServer server = JoinServer.start(cfg, oidc, java.time.Instant::now);
        Runtime.getRuntime().addShutdownHook(new Thread(server::close, "shutdown"));
        Log.info("vpnit web: %s (listening on %s; identity provider OK, %d signing keys; group %s; %d devices per user)",
                cfg.publicUrl(), cfg.listen(), keys, cfg.requiredGroup(), cfg.maxDevices());
        server.awaitStop();
    }

    private static void oidcCheck(List<String> raw) throws Exception {
        if (raw.size() != 1) throw new IllegalArgumentException("usage: vpnit oidc-check <issuer-url>");
        Oidc oidc = new Oidc(raw.getFirst(), "check", "check", httpClient(), java.time.Instant::now);
        int keys = checkProvider(oidc, raw.getFirst()).size();
        Oidc.Provider p = oidc.provider();
        System.out.println("sign-in page:   " + p.authorizationEndpoint());
        System.out.println("token endpoint: " + p.tokenEndpoint());
        System.out.println("sign-out page:  " + p.logoutEndpoint());
        System.out.println("signing keys:   " + keys);
    }

    /** Loads discovery and the signing keys, turning failures into a message that says what to check. */
    private static java.util.Map<String, java.security.PublicKey> checkProvider(Oidc oidc, String issuer) {
        try {
            oidc.provider();
            var keys = oidc.fetchKeys();
            if (keys.isEmpty()) throw new java.io.IOException("it publishes no RSA signing keys");
            return keys;
        } catch (java.io.IOException e) {
            throw new IllegalArgumentException("can't use the identity provider " + issuer + ": " + e.getMessage()
                    + "\n  For Cognito, Issuer is https://cognito-idp.<region>.amazonaws.com/<user pool id> (no trailing path)");
        }
    }

    private static java.net.http.HttpClient httpClient() {
        return java.net.http.HttpClient.newBuilder()
                .connectTimeout(java.time.Duration.ofSeconds(10))
                .followRedirects(java.net.http.HttpClient.Redirect.NEVER)
                .build();
    }

    // =====================================================================================================
    // Debugging
    // =====================================================================================================

    /** M1: the original TunTunnel, now with automatic interface configuration. */
    private static void plain(List<String> a) throws Exception {
        if (a.size() != 4) usageExit();
        String ifName = a.get(0);
        String address = a.get(1);
        int listenPort = Integer.parseInt(a.get(2));
        InetSocketAddress peer = parseHostPort(a.get(3));

        TunDevice tun = TunDevice.open(ifName);
        NetConfig.addAddress(tun.name(), address);
        NetConfig.setMtuAndUp(tun.name(), 1420);
        DatagramChannel udp = DatagramChannel.open().bind(new InetSocketAddress(listenPort));
        Log.warn("PLAIN MODE: traffic is NOT encrypted or authenticated");
        Log.info("%s up with %s, UDP :%d <-> %s", tun.name(), address, listenPort, peer);
        new PlainTunnel(tun, udp, peer).run();
    }

    /** Writes a file only its owner can read (configs hold private keys). Creates the directory (0700) if needed. */
    static void writePrivateFile(Path file, String content) throws IOException {
        Path dir = file.toAbsolutePath().getParent();
        if (!Files.isDirectory(dir)) {
            Files.createDirectories(dir, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        }
        if (!Files.exists(file)) {
            Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        }
        PeerAdmin.writeAtomically(file, content);
    }

    /** Parses and resolves (DNS) "host:port" or "[v6]:port". */
    public static InetSocketAddress parseHostPort(String s) {
        InetSocketAddress u = parseHostPortUnresolved(s);
        return new InetSocketAddress(u.getHostString(), u.getPort());
    }

    /** Parses "host:port" or "[v6]:port" without any DNS lookup. */
    public static InetSocketAddress parseHostPortUnresolved(String s) {
        int i = s.lastIndexOf(':');
        if (i <= 0) throw new IllegalArgumentException("expected host:port, got " + s);
        String host = s.substring(0, i);
        if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length() - 1);
        int port;
        try {
            port = Integer.parseInt(s.substring(i + 1));
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("bad port in " + s);
        }
        if (port < 1 || port > 65535) throw new IllegalArgumentException("port out of range in " + s);
        return InetSocketAddress.createUnresolved(host, port);
    }
}
