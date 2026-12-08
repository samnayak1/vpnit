package vpnit;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import vpnit.crypto.Keys;
import vpnit.engine.Device;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;

/**
 * `vpnit ui`: a local web page to set up, connect and disconnect, served on localhost (::1 and 127.0.0.1) only.
 *
 * <p>This server can change the machine's routing as root, so every request is checked:
 * <ul>
 *   <li><b>Token</b>: a random 128-bit token, printed in the URL fragment ({@code #t=...}), must be sent in the
 *       {@code X-Vpnit-Token} header. Other local users and other websites don't have it. Browsers only send custom
 *       headers cross-origin after a CORS preflight, which this server never approves.</li>
 *   <li><b>Host header</b> must be localhost, 127.0.0.1 or [::1] with our port. This defeats DNS rebinding, where a malicious
 *       site points its own hostname at 127.0.0.1 to make the browser treat this server as same-origin.</li>
 *   <li><b>Origin</b>, if present, must be this server, and POST bodies must be form-encoded.</li>
 *   <li>The page refuses to be framed (clickjacking) and isn't cached.</li>
 * </ul>
 */
final class UiServer implements AutoCloseable {

    /** A live connection; {@link Tunnel} in production, a fake in tests. */
    interface Connection extends AutoCloseable {
        String interfaceName();

        List<Device.PeerStats> peerStats();

        @Override
        void close();
    }

    interface Connector {
        Connection connect(Config cfg) throws Exception;
    }

    private static final int MAX_BODY = 64 * 1024;

    private final Path configPath;
    private final Connector connector;
    /** Listening on both ::1 and 127.0.0.1 (see {@link #start}). */
    private final List<HttpServer> servers;
    private final int port;
    private final String token;
    private final CountDownLatch stopped = new CountDownLatch(1);
    private volatile Connection connection;
    private volatile String lastError;
    private volatile String notice;

    private UiServer(Path configPath, Connector connector, List<HttpServer> servers, int port, String token) {
        this.configPath = configPath;
        this.connector = connector;
        this.servers = servers;
        this.port = port;
        this.token = token;
    }

    /**
     * Listens on IPv6 loopback (::1) and IPv4 loopback (127.0.0.1), same port. Java binds "127.0.0.1" as an
     * IPv4-mapped address on an IPv6 socket, and WSL's localhost forwarding doesn't relay those to Windows, while it
     * does relay ::1; a browser on Windows opening http://localhost:PORT then reaches this server. If one of the two
     * can't be bound (IPv6 disabled, say), the other is enough.
     */
    static UiServer start(Path configPath, int port, Connector connector) throws IOException {
        byte[] t = new byte[16];
        new SecureRandom().nextBytes(t);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(t);
        java.util.ArrayList<HttpServer> bound = new java.util.ArrayList<>();
        IOException firstError = null;
        for (String addr : new String[] {"::1", "127.0.0.1"}) {
            try {
                bound.add(HttpServer.create(new InetSocketAddress(InetAddress.getByName(addr), port), 16));
                port = bound.getFirst().getAddress().getPort(); // with --port 0, the second listener reuses the first's
            } catch (java.net.BindException e) {
                if (e.getMessage() != null && e.getMessage().contains("in use")) {
                    bound.forEach(h -> h.stop(0));
                    throw new IllegalArgumentException("port " + port + " is already in use; pick another with --port");
                }
                if (firstError == null) firstError = e;
            } catch (IOException e) {
                if (firstError == null) firstError = e;
            }
        }
        if (bound.isEmpty()) throw firstError;
        UiServer s = new UiServer(configPath, connector, List.copyOf(bound), port, token);
        var pool = Executors.newFixedThreadPool(2, r -> Thread.ofPlatform().name("ui-http").daemon(true).unstarted(r));
        for (HttpServer h : bound) {
            h.createContext("/", s::handle);
            h.setExecutor(pool);
            h.start();
        }
        return s;
    }

    String url() {
        return "http://localhost:" + port + "/#t=" + token;
    }

    int port() {
        return port;
    }

    String token() {
        return token;
    }

    void awaitStop() throws InterruptedException {
        stopped.await();
    }

    @Override
    public synchronized void close() {
        Connection c = connection;
        connection = null;
        if (c != null) c.close();
        servers.forEach(h -> h.stop(0));
        stopped.countDown();
    }

    // =====================================================================================================
    // Request handling
    // =====================================================================================================

    private void handle(HttpExchange ex) throws IOException {
        try (ex) {
            Headers rh = ex.getResponseHeaders();
            rh.set("X-Frame-Options", "DENY");
            rh.set("X-Content-Type-Options", "nosniff");
            rh.set("Referrer-Policy", "no-referrer");
            rh.set("Cache-Control", "no-store");

            String host = ex.getRequestHeaders().getFirst("Host");
            if (!isOurHost(host)) {
                send(ex, 403, "text/plain", "forbidden: unexpected Host header");
                return;
            }
            String path = ex.getRequestURI().getPath();
            String method = ex.getRequestMethod();
            if (path.equals("/") && method.equals("GET")) {
                rh.set("Content-Security-Policy", CSP);
                send(ex, 200, "text/html; charset=utf-8", page());
                return;
            }
            if (path.equals("/ui.js")) {
                Assets.serve(ex, "/vpnit/ui/ui.js", false);
                return;
            }
            if (Assets.servePolymorph(ex, path)) return;
            if (!path.startsWith("/api/")) {
                send(ex, 404, "text/plain", "not found");
                return;
            }
            if (!tokenOk(ex.getRequestHeaders().getFirst("X-Vpnit-Token"))) {
                sendJson(ex, 401, "{\"error\":" + q("missing or wrong access token: open the link printed by `vpnit ui`") + "}");
                return;
            }
            Map<String, String> form = Map.of();
            if (method.equals("POST")) {
                String origin = ex.getRequestHeaders().getFirst("Origin");
                if (origin != null && !(origin.startsWith("http://") && isOurHost(origin.substring(7)))) {
                    sendJson(ex, 403, "{\"error\":\"cross-origin request refused\"}");
                    return;
                }
                String ct = ex.getRequestHeaders().getFirst("Content-Type");
                if (ct == null || !ct.startsWith("application/x-www-form-urlencoded")) {
                    sendJson(ex, 415, "{\"error\":\"expected a form-encoded body\"}");
                    return;
                }
                form = parseForm(ex.getRequestBody());
            } else if (!method.equals("GET")) {
                sendJson(ex, 405, "{\"error\":\"method not allowed\"}");
                return;
            }
            try {
                String body = switch (method + " " + path) {
                    case "GET /api/state" -> state();
                    case "POST /api/key" -> generateKey();
                    case "POST /api/setup" -> setup(form);
                    case "POST /api/connect" -> connect();
                    case "POST /api/disconnect" -> disconnect();
                    default -> null;
                };
                if (body == null) sendJson(ex, 404, "{\"error\":\"not found\"}");
                else sendJson(ex, 200, body);
            } catch (IllegalArgumentException | IllegalStateException e) {
                sendJson(ex, 400, "{\"error\":" + q(e.getMessage()) + "}");
            } catch (Exception e) {
                Log.warn("ui: %s", e);
                sendJson(ex, 500, "{\"error\":" + q(String.valueOf(e.getMessage())) + "}");
            }
        }
    }

    /** Host header (or Origin without the scheme) naming this server; anything else may be DNS rebinding. */
    private boolean isOurHost(String hostAndPort) {
        return hostAndPort != null && (hostAndPort.equals("localhost:" + port) || hostAndPort.equals("127.0.0.1:" + port)
                || hostAndPort.equals("[::1]:" + port));
    }

    private boolean tokenOk(String presented) {
        return presented != null
                && MessageDigest.isEqual(presented.getBytes(StandardCharsets.UTF_8), token.getBytes(StandardCharsets.UTF_8));
    }

    // =====================================================================================================
    // Actions
    // =====================================================================================================

    private synchronized String generateKey() throws IOException {
        String pub = ClientSetup.ensureKey(configPath);
        notice = "Your public key is ready. Send it to the server admin, who runs: vpnit peer add <your-name> --pubkey " + pub;
        return state();
    }

    private synchronized String setup(Map<String, String> f) throws IOException {
        if (connection != null) throw new IllegalStateException("disconnect before changing the setup");
        boolean full = "full".equals(f.get("mode"));
        String invite = f.getOrDefault("invite", "").strip();
        ClientSetup.Result r;
        if (!invite.isEmpty()) {
            r = ClientSetup.fromInvite(configPath, Invite.decode(invite), full);
            notice = "Saved. You can connect now.";
        } else {
            for (String k : new String[] {"endpoint", "server", "address"}) {
                if (f.getOrDefault(k, "").isBlank()) throw new IllegalArgumentException("fill in all fields (missing: " + k + ")");
            }
            r = ClientSetup.manual(configPath, f.get("endpoint"), f.get("server").strip(), f.get("address"), full);
            notice = r.generatedKey()
                    ? "Saved, with a new key. The server must know it before you can connect: send the admin your public key."
                    : "Saved. You can connect now.";
        }
        lastError = null;
        return state();
    }

    private synchronized String connect() throws Exception {
        if (connection != null) return state();
        if (!Files.exists(configPath)) throw new IllegalStateException("set up the connection first");
        try {
            connection = connector.connect(Config.load(configPath));
            lastError = null;
            notice = null;
        } catch (Exception e) {
            lastError = "Could not connect: " + e.getMessage();
            Log.warn("ui: connect failed: %s", e.getMessage());
        }
        return state();
    }

    private synchronized String disconnect() {
        Connection c = connection;
        connection = null;
        if (c != null) c.close();
        notice = null;
        return state();
    }

    // =====================================================================================================
    // State as JSON
    // =====================================================================================================

    private String state() {
        StringBuilder j = new StringBuilder("{");
        field(j, "configPath", configPath.toString());
        byte[] priv = ClientSetup.findPrivateKey(configPath);
        field(j, "publicKey", priv == null ? null : Keys.encode(Keys.publicKey(priv)));

        Config cfg = null;
        String configError = null;
        if (Files.exists(configPath)) {
            try {
                cfg = Config.load(configPath);
            } catch (IOException | IllegalArgumentException e) {
                configError = e.getMessage();
            }
        }
        j.append("\"configured\":").append(cfg != null && !cfg.peers().isEmpty()).append(',');
        field(j, "configError", configError);
        if (cfg != null && !cfg.peers().isEmpty()) {
            Config.PeerConfig server = cfg.peers().getFirst();
            field(j, "serverEndpoint", server.endpoint());
            field(j, "serverKey", Keys.encode(server.publicKey()));
            field(j, "address", String.join(", ", cfg.iface().addresses()));
            field(j, "mode", ClientSetup.mode(cfg));
        }
        Connection c = connection;
        j.append("\"connected\":").append(c != null).append(',');
        if (c != null) {
            field(j, "interface", c.interfaceName());
            List<Device.PeerStats> stats = c.peerStats();
            if (!stats.isEmpty()) {
                Device.PeerStats s = stats.getFirst();
                j.append("\"handshakeSecondsAgo\":").append(s.handshakeSecondsAgo()).append(',');
                j.append("\"rxBytes\":").append(s.rxBytes()).append(',');
                j.append("\"txBytes\":").append(s.txBytes()).append(',');
                j.append("\"sessionActive\":").append(s.sessionActive()).append(',');
            }
        }
        field(j, "notice", notice);
        field(j, "error", lastError);
        j.setLength(j.length() - 1);
        return j.append('}').toString();
    }

    private static void field(StringBuilder j, String name, String value) {
        j.append(q(name)).append(':').append(value == null ? "null" : q(value)).append(',');
    }

    /** JSON string literal. */
    static String q(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"' -> b.append("\\\"");
                case '\\' -> b.append("\\\\");
                case '\n' -> b.append("\\n");
                case '\r' -> b.append("\\r");
                case '\t' -> b.append("\\t");
                case '<' -> b.append("\\u003c"); // never let a value close a <script> if it ends up in HTML
                default -> {
                    if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
                }
            }
        }
        return b.append('"').toString();
    }

    // =====================================================================================================
    // Plumbing
    // =====================================================================================================

    static Map<String, String> parseForm(InputStream in) throws IOException {
        byte[] body = in.readNBytes(MAX_BODY + 1);
        if (body.length > MAX_BODY) throw new IOException("request too large");
        Map<String, String> m = new HashMap<>();
        for (String pair : new String(body, StandardCharsets.UTF_8).split("&")) {
            if (pair.isEmpty()) continue;
            int eq = pair.indexOf('=');
            String k = URLDecoder.decode(eq < 0 ? pair : pair.substring(0, eq), StandardCharsets.UTF_8);
            String v = eq < 0 ? "" : URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
            m.put(k, v);
        }
        return m;
    }

    /** For the page and its scripts: everything from this origin, nothing inline. */
    static final String CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
            + "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

    private static byte[] pageBytes;

    private static synchronized byte[] page() throws IOException {
        if (pageBytes == null) {
            try (InputStream in = UiServer.class.getResourceAsStream("/vpnit/ui/index.html")) {
                if (in == null) throw new IOException("ui page missing from the build");
                pageBytes = in.readAllBytes();
            }
        }
        return pageBytes;
    }

    static void send(HttpExchange ex, int code, String type, String body) throws IOException {
        send(ex, code, type, body.getBytes(StandardCharsets.UTF_8));
    }

    static void send(HttpExchange ex, int code, String type, byte[] body) throws IOException {
        ex.getResponseHeaders().set("Content-Type", type);
        if (ex.getRequestMethod().equals("HEAD")) { // headers only: a HEAD response must not have a body
            ex.sendResponseHeaders(code, -1);
            return;
        }
        ex.sendResponseHeaders(code, body.length);
        try (OutputStream out = ex.getResponseBody()) {
            out.write(body);
        }
    }

    static void sendJson(HttpExchange ex, int code, String json) throws IOException {
        send(ex, code, "application/json", json);
    }
}
