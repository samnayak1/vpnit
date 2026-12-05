package vpnit;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import vpnit.crypto.Keys;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * `vpnit web`: the public sign-up site (e.g. https://join-vpnit.example.com, behind Caddy for HTTPS).
 *
 * <p>People sign in or sign up with Cognito. Members of the configured Cognito group (e.g. vpn-users) can add up to
 * MaxDevices devices: they paste the public key that `vpnit ui` generated on the device ("Generate my key"), and get an
 * invite with no secret in it. Private keys never pass through this site. Everyone else sees "waiting for approval";
 * the admin approves people by adding them to the group in Cognito.
 *
 * <p>Security: sign-in uses the authorization-code flow with PKCE, a state value tied to the browser by a short-lived
 * cookie, and a nonce checked inside the signature-verified ID token ({@link Oidc}). Sessions are random 256-bit ids in
 * an HttpOnly, Secure, SameSite=Lax {@code __Host-} cookie, kept in memory (a restart signs everyone out). Every form
 * carries a per-session CSRF token and must come from this site's Origin. The Host header must be the public name.
 * Pages use no JavaScript and every value is HTML-escaped.
 */
final class JoinServer implements AutoCloseable {
    private static final Duration SESSION_TTL = Duration.ofHours(8);
    private static final Duration LOGIN_TTL = Duration.ofMinutes(10);
    private static final int MAX_PENDING_LOGINS = 10_000;
    private static final Pattern DEVICE = Pattern.compile("[A-Za-z0-9-]{1,16}");

    record Session(String subject, String email, List<String> groups, String csrf, Instant expires) {}

    private record Login(String verifier, String nonce, Instant expires) {}

    private final WebConfig cfg;
    private final Oidc oidc;
    private final Supplier<Instant> now;
    private final HttpServer http;
    private final Map<String, Session> sessions = new ConcurrentHashMap<>();
    private final Map<String, Login> logins = new ConcurrentHashMap<>();
    private final String sessionCookie;
    private final String loginCookie;
    private final CountDownLatch stopped = new CountDownLatch(1);
    /** The vpnit binary offered at {@link #DOWNLOAD_PATH} (this server's own), or null when running from the jar. */
    private final Path download;
    private final String downloadSha256;

    static final String DOWNLOAD_PATH = "/download/vpnit-linux-x86_64";

    private JoinServer(WebConfig cfg, Oidc oidc, Supplier<Instant> now, HttpServer http, Path download) throws IOException {
        this.download = download;
        this.downloadSha256 = download == null ? null : sha256(download);
        this.cfg = cfg;
        this.oidc = oidc;
        this.now = now;
        this.http = http;
        // __Host- cookies must be Secure, Path=/ and have no Domain: they can't be set or read by other subdomains.
        this.sessionCookie = cfg.secure() ? "__Host-vpnit" : "vpnit";
        this.loginCookie = cfg.secure() ? "__Host-vpnit-login" : "vpnit-login";
    }

    static JoinServer start(WebConfig cfg, Oidc oidc, Supplier<Instant> now) throws IOException {
        return start(cfg, oidc, now, selfBinary());
    }

    /** @param download the binary to offer for download, or null for none */
    static JoinServer start(WebConfig cfg, Oidc oidc, Supplier<Instant> now, Path download) throws IOException {
        int i = cfg.listen().lastIndexOf(':');
        if (i <= 0) throw new IllegalArgumentException("Listen must be HOST:PORT, e.g. 127.0.0.1:3000");
        String host = cfg.listen().substring(0, i).replace("[", "").replace("]", "");
        int port = Integer.parseInt(cfg.listen().substring(i + 1));
        HttpServer http = HttpServer.create(new InetSocketAddress(InetAddress.ofLiteral(host), port), 64);
        JoinServer s = new JoinServer(cfg, oidc, now, http, download);
        http.createContext("/", s::handle);
        http.setExecutor(Executors.newFixedThreadPool(4, r -> Thread.ofPlatform().name("web").daemon(true).unstarted(r)));
        http.start();
        return s;
    }

    int port() {
        return http.getAddress().getPort();
    }

    void awaitStop() throws InterruptedException {
        stopped.await();
    }

    @Override
    public void close() {
        http.stop(0);
        stopped.countDown();
    }

    // =====================================================================================================
    // Routing
    // =====================================================================================================

    private void handle(HttpExchange ex) throws IOException {
        try (ex) {
            Headers h = ex.getResponseHeaders();
            h.set("X-Frame-Options", "DENY");
            h.set("X-Content-Type-Options", "nosniff");
            h.set("Referrer-Policy", "same-origin");
            h.set("Cache-Control", "no-store");
            h.set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; frame-ancestors 'none'");
            if (cfg.secure()) h.set("Strict-Transport-Security", "max-age=31536000");

            if (!cfg.host().equalsIgnoreCase(ex.getRequestHeaders().getFirst("Host"))) {
                UiServer.send(ex, 400, "text/plain", "unexpected Host header");
                return;
            }
            String route = ex.getRequestMethod() + " " + ex.getRequestURI().getPath();
            try {
                switch (route) {
                    case "GET /" -> home(ex);
                    case "GET /login" -> login(ex);
                    case "GET /callback" -> callback(ex);
                    case "POST /logout" -> logout(ex);
                    case "POST /devices" -> addDevice(ex);
                    case "POST /devices/remove" -> removeDevice(ex);
                    case "GET /healthz" -> UiServer.send(ex, 200, "text/plain", "ok");
                    case "GET " + DOWNLOAD_PATH -> sendBinary(ex);
                    default -> page(ex, 404, "Not found", "<p>There's nothing here. <a href=\"/\">Go to the start page</a>.</p>");
                }
            } catch (Refused r) {
                page(ex, r.status, "Something went wrong", "<p>" + esc(r.getMessage()) + "</p><p><a href=\"/\">Back to the start page</a></p>");
            } catch (IOException | RuntimeException e) {
                Log.warn("web: %s %s failed: %s", ex.getRequestMethod(), ex.getRequestURI().getPath(), e);
                page(ex, 500, "Something went wrong",
                        "<p>The server couldn't complete that. Try again in a moment.</p><p><a href=\"/\">Back to the start page</a></p>");
            }
        }
    }

    /** A request we refuse on purpose, with a message for the user. */
    private static final class Refused extends RuntimeException {
        final int status;

        Refused(int status, String message) {
            super(message);
            this.status = status;
        }
    }

    // =====================================================================================================
    // Download
    // =====================================================================================================

    /**
     * The native vpnit binary this server runs (users' devices need the same program, and the server is Linux x86_64
     * like them). Null when running on the JVM: then there's nothing sensible to offer.
     */
    static Path selfBinary() {
        try {
            Path p = Path.of("/proc/self/exe").toRealPath();
            String n = p.getFileName().toString();
            return n.equals("java") || n.startsWith("java") ? null : p;
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    private static String sha256(Path p) throws IOException {
        try (var in = Files.newInputStream(p)) {
            MessageDigest d = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[1 << 16];
            for (int n; (n = in.read(buf)) > 0; ) d.update(buf, 0, n);
            return java.util.HexFormat.of().formatHex(d.digest());
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private void sendBinary(HttpExchange ex) throws IOException {
        if (download == null) throw new Refused(404, "The app isn't available for download from this server.");
        Headers h = ex.getResponseHeaders();
        h.set("Content-Type", "application/octet-stream");
        h.set("Content-Disposition", "attachment; filename=\"vpnit\"");
        h.set("Cache-Control", "no-cache");
        ex.sendResponseHeaders(200, Files.size(download));
        // Streamed: the binary is ~30 MB and the service's memory is capped.
        try (var out = ex.getResponseBody()) {
            Files.copy(download, out);
        }
    }

    /** Install commands for the app, or a note when this server has none to offer. */
    private String installSteps() {
        if (download == null) {
            return "<p>Ask the administrator for the vpnit app for Linux.</p>";
        }
        String url = cfg.origin() + DOWNLOAD_PATH;
        return """
                <p>Linux on x86_64 (Ubuntu 22.04 or newer, Debian 12, Fedora, WSL2). In a terminal on the device:</p>
                <pre class="cmd">curl -fLo /tmp/vpnit %s
                echo "%s  /tmp/vpnit" | sha256sum -c
                sudo install -m 0755 /tmp/vpnit /usr/local/bin/vpnit
                sudo vpnit ui</pre>
                <p class="muted">The second line checks the download: it must print <code>/tmp/vpnit: OK</code>. Stop if it doesn't.
                   Or <a href="%s" download>download it with your browser</a>.</p>
                """.formatted(esc(url), esc(downloadSha256), esc(DOWNLOAD_PATH));
    }

    // =====================================================================================================
    // Sign-in
    // =====================================================================================================

    private void home(HttpExchange ex) throws IOException {
        Session s = session(ex);
        if (s == null) {
            page(ex, 200, "Join the VPN", landing());
        } else if (!s.groups().contains(cfg.requiredGroup())) {
            page(ex, 200, "Waiting for approval", pending(s));
        } else {
            page(ex, 200, "Your devices", dashboard(s, null, null));
        }
    }

    private void login(HttpExchange ex) throws IOException {
        Instant t = now.get();
        if (logins.size() > MAX_PENDING_LOGINS) {
            logins.values().removeIf(l -> l.expires().isBefore(t));
            if (logins.size() > MAX_PENDING_LOGINS) throw new Refused(503, "Too many sign-ins at once. Try again in a few minutes.");
        }
        String state = Oidc.random(24);
        Login l = new Login(Oidc.random(32), Oidc.random(24), t.plus(LOGIN_TTL));
        logins.put(state, l);
        setCookie(ex, loginCookie, state, LOGIN_TTL);
        redirect(ex, oidc.authorizeUrl(cfg.callbackUrl(), state, l.nonce(), l.verifier()));
    }

    private void callback(HttpExchange ex) throws IOException {
        Map<String, String> q = query(ex);
        if (q.containsKey("error")) {
            throw new Refused(400, "Sign-in didn't complete: " + q.getOrDefault("error_description", q.get("error")) + ".");
        }
        String state = q.get("state");
        String code = q.get("code");
        String cookie = cookie(ex, loginCookie);
        if (state == null || code == null || cookie == null || !equal(state, cookie)) {
            throw new Refused(400, "This sign-in link is invalid or was started in another browser. Please sign in again.");
        }
        Login l = logins.remove(state);
        if (l == null || l.expires().isBefore(now.get())) throw new Refused(400, "That sign-in took too long. Please sign in again.");

        Oidc.Identity id;
        try {
            id = oidc.signIn(code, cfg.callbackUrl(), l.verifier(), l.nonce());
        } catch (IOException e) {
            Log.warn("web: sign-in failed: %s", e.getMessage());
            throw new Refused(400, "Sign-in couldn't be verified. Please try again.");
        }
        String sid = Oidc.random(32);
        sessions.put(sid, new Session(id.subject(), id.email(), id.groups(), Oidc.random(24), now.get().plus(SESSION_TTL)));
        clearCookie(ex, loginCookie);
        setCookie(ex, sessionCookie, sid, SESSION_TTL);
        Log.info("web: %s signed in%s", id.email(), id.groups().contains(cfg.requiredGroup()) ? "" : " (not approved yet)");
        redirect(ex, "/");
    }

    private void logout(HttpExchange ex) throws IOException {
        Map<String, String> f = form(ex);
        Session s = requireSession(ex, f);
        sessions.values().remove(s);
        clearCookie(ex, sessionCookie);
        redirect(ex, oidc.logoutUrl(cfg.origin() + "/"));
    }

    // =====================================================================================================
    // Devices
    // =====================================================================================================

    private void addDevice(HttpExchange ex) throws IOException {
        Map<String, String> f = form(ex);
        Session s = requireMember(ex, f);
        String label = f.getOrDefault("name", "").strip();
        String key = f.getOrDefault("publicKey", "").strip();
        String error = null;
        ServerAdmin.Added added = null;
        try {
            if (!DEVICE.matcher(label).matches()) {
                throw new IllegalArgumentException("A device name may use letters, digits and '-', up to 16 characters (e.g. laptop).");
            }
            try {
                Keys.decode(key);
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("That isn't a vpnit public key. Copy it from \"Your key\" in vpnit ui on the device.");
            }
            List<PeerStore.Row> mine = ServerAdmin.devicesOf(cfg.serverConfig(), s.subject());
            if (mine.size() >= cfg.maxDevices()) {
                throw new IllegalArgumentException("You already have " + cfg.maxDevices() + " devices. Remove one to add another.");
            }
            String name = peerName(s, label, false);
            String alt = peerName(s, label, true);
            if (mine.stream().anyMatch(r -> r.name().equals(name) || r.name().equals(alt))) {
                throw new IllegalArgumentException("You already have a device called " + label.toLowerCase(Locale.ROOT) + ".");
            }
            try {
                added = ServerAdmin.add(cfg.serverConfig(), name, key, null, s.subject(), s.email());
            } catch (IllegalArgumentException e) {
                if (!e.getMessage().startsWith("a client named")) throw e;
                // someone else's email starts the same way (alice@a.com vs alice@b.com): add part of the user id
                added = ServerAdmin.add(cfg.serverConfig(), alt, key, null, s.subject(), s.email());
            }
            Log.info("web: %s added device %s (%s)", s.email(), added.name(), added.address());
        } catch (IllegalArgumentException e) {
            error = e.getMessage();
        }
        page(ex, 200, "Your devices", dashboard(s, added, error));
    }

    private void removeDevice(HttpExchange ex) throws IOException {
        Map<String, String> f = form(ex);
        Session s = requireSession(ex, f); // also without the group: people can always remove their own devices
        String key = f.getOrDefault("publicKey", "");
        boolean owned = ServerAdmin.devicesOf(cfg.serverConfig(), s.subject()).stream().anyMatch(r -> r.publicKey().equals(key));
        if (!owned) throw new Refused(403, "That device isn't one of yours.");
        ServerAdmin.remove(cfg.serverConfig(), Keys.decode(key));
        Log.info("web: %s removed a device", s.email());
        redirect(ex, "/");
    }

    /**
     * Peer names are unique on the server: "alice-laptop", from the email's local part and the device label; with
     * {@code withId}, "alice.1a2b-laptop" (part of the user id) for when another user already took the short name.
     */
    private static String peerName(Session s, String label, boolean withId) {
        String who = s.email() == null ? "" : s.email().toLowerCase(Locale.ROOT).replaceAll("@.*", "").replaceAll("[^a-z0-9-]", "");
        String id = s.subject().toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]", "");
        id = id.substring(0, Math.min(4, id.length()));
        if (who.isEmpty()) {
            who = "user";
            withId = true;
        }
        int max = withId ? 10 : 15; // name ≤ 32: who(.id) + "-" + label(16)
        if (who.length() > max) who = who.substring(0, max);
        return who + (withId ? "." + id : "") + "-" + label.toLowerCase(Locale.ROOT);
    }

    // =====================================================================================================
    // Sessions, forms, cookies
    // =====================================================================================================

    private Session session(HttpExchange ex) {
        String sid = cookie(ex, sessionCookie);
        if (sid == null) return null;
        Session s = sessions.get(sid);
        if (s == null) return null;
        if (s.expires().isBefore(now.get())) {
            sessions.remove(sid);
            return null;
        }
        return s;
    }

    private Session requireSession(HttpExchange ex, Map<String, String> form) {
        Session s = session(ex);
        if (s == null) throw new Refused(401, "Your session has ended. Please sign in again.");
        if (!equal(s.csrf(), form.getOrDefault("csrf", ""))) throw new Refused(403, "This form has expired. Go back, reload the page and try again.");
        return s;
    }

    private Session requireMember(HttpExchange ex, Map<String, String> form) {
        Session s = requireSession(ex, form);
        if (!s.groups().contains(cfg.requiredGroup())) throw new Refused(403, "Your account isn't approved for VPN access yet.");
        return s;
    }

    /** POST body; refuses forms that don't come from this site (Origin, or Referer when a browser omits Origin). */
    private Map<String, String> form(HttpExchange ex) throws IOException {
        String origin = ex.getRequestHeaders().getFirst("Origin");
        String referer = ex.getRequestHeaders().getFirst("Referer");
        boolean sameSite = origin != null ? origin.equals(cfg.origin())
                : referer != null && (referer.equals(cfg.origin()) || referer.startsWith(cfg.origin() + "/"));
        if (!sameSite) throw new Refused(403, "Forms can only be sent from this site.");
        String ct = ex.getRequestHeaders().getFirst("Content-Type");
        if (ct == null || !ct.startsWith("application/x-www-form-urlencoded")) throw new Refused(415, "Unexpected form encoding.");
        return UiServer.parseForm(ex.getRequestBody());
    }

    private static Map<String, String> query(HttpExchange ex) throws IOException {
        String raw = ex.getRequestURI().getRawQuery();
        return raw == null ? Map.of() : UiServer.parseForm(new ByteArrayInputStream(raw.getBytes(StandardCharsets.US_ASCII)));
    }

    private static String cookie(HttpExchange ex, String name) {
        List<String> headers = ex.getRequestHeaders().get("Cookie");
        if (headers == null) return null;
        for (String header : headers) {
            for (String part : header.split(";")) {
                int eq = part.indexOf('=');
                if (eq > 0 && part.substring(0, eq).strip().equals(name)) return part.substring(eq + 1).strip();
            }
        }
        return null;
    }

    private void setCookie(HttpExchange ex, String name, String value, Duration ttl) {
        ex.getResponseHeaders().add("Set-Cookie", name + "=" + value + "; Path=/; Max-Age=" + ttl.getSeconds()
                + "; HttpOnly; SameSite=Lax" + (cfg.secure() ? "; Secure" : ""));
    }

    private void clearCookie(HttpExchange ex, String name) {
        ex.getResponseHeaders().add("Set-Cookie", name + "=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax" + (cfg.secure() ? "; Secure" : ""));
    }

    private static boolean equal(String a, String b) {
        return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }

    private static void redirect(HttpExchange ex, String location) throws IOException {
        ex.getResponseHeaders().set("Location", location);
        ex.sendResponseHeaders(303, -1);
    }

    // =====================================================================================================
    // Pages
    // =====================================================================================================

    /** The home page for visitors who aren't signed in: what vpnit is, how joining works, and the sign-in button. */
    private String landing() {
        return """
                <section class="card hero">
                  <div class="hero-text">
                    <p class="eyebrow">Open sign up · approved by hand · up to %1$d devices each</p>
                    <h1>vpnit, a small private VPN</h1>
                    <div class="chips">
                      <div class="chip"><b>ChaCha20</b><span>on every packet</span></div>
                      <div class="chip"><b>%1$d</b><span>devices per person</span></div>
                      <div class="chip"><b>0</b><span>private keys kept here</span></div>
                    </div>
                  </div>
                  <div class="hero-actions">
                    <a class="button mint big" href="/login">Sign in<small>or create an account</small></a>
                    <a class="button yellow big" href="#how">How it works<small>four short steps</small></a>
                  </div>
                </section>

                <section class="grid3">
                  <div class="card feature"><span class="badge b1">%2$s</span><p class="tag">Encryption</p><h2>Modern and fast</h2>
                    <p>A Noise handshake with Curve25519 keys and ChaCha20 Poly1305 for every packet: the same building
                       blocks WireGuard uses.</p></div>
                  <div class="card feature"><span class="badge b2">%3$s</span><p class="tag">Keys</p><h2>Yours stays with you</h2>
                    <p>Each device makes its own key pair. Only the public half is ever sent here, so this site never
                       holds anything that could unlock your traffic.</p></div>
                  <div class="card feature"><span class="badge b3">%4$s</span><p class="tag">Routing</p><h2>You choose the route</h2>
                    <p>Send all your traffic through the VPN, or only traffic for the VPN network. Switch any time
                       from the app on your device.</p></div>
                </section>

                <section id="how" class="section">
                  <h2 class="title">How it <em>works</em></h2>
                  <div class="grid4">
                    <div class="card step"><span class="num">01</span><h3>Create an account</h3>
                      <p>Sign up with your email address and confirm it.</p></div>
                    <div class="card step"><span class="num">02</span><h3>Get approved</h3>
                      <p>The administrator approves new accounts by hand.</p></div>
                    <div class="card step"><span class="num">03</span><h3>Add your devices</h3>
                      <p>Install the app (below), run <code>sudo vpnit ui</code>, click <strong>Generate my key</strong> and paste the key here.</p></div>
                    <div class="card step"><span class="num">04</span><h3>Connect</h3>
                      <p>Paste the invite this site gives you into <code>vpnit ui</code> and click <strong>Connect</strong>.</p></div>
                  </div>
                </section>

                <section class="section" id="install">
                  <h2 class="title">Get the <em>app</em></h2>
                  <div class="card">%5$s</div>
                </section>

                <section class="section">
                  <h2 class="title">Good to <em>know</em></h2>
                  <div class="card">
                    <dl class="faq">
                      <dt>Which devices work?</dt>
                      <dd>Linux, including WSL2 on Windows. With WSL2, only programs running inside WSL use the VPN.</dd>
                      <dt>What does this site keep?</dt>
                      <dd>Your email address, and for each device its name, public key, VPN address and when it was added.</dd>
                      <dt>Can I remove a device?</dt>
                      <dd>Yes. Sign in and click <strong>Remove</strong> next to it. It is cut off at once.</dd>
                    </dl>
                  </div>
                </section>

                <section class="card closing">
                  <h2 class="title">Ready when <em>you are</em></h2>
                  <div class="actions">
                    <a class="button mint" href="/login">Sign in or create an account</a>
                  </div>
                </section>
                """.formatted(cfg.maxDevices(), ICON_LOCK, ICON_KEY, ICON_ROUTE, installSteps());
    }

    // Small inline icons (no images, so the strict Content-Security-Policy stays as it is).
    private static final String ICON_LOCK = "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><rect x=\"5\" y=\"11\" width=\"14\" height=\"9\" rx=\"2\"/><path d=\"M8 11V8a4 4 0 0 1 8 0v3\"/></svg>";
    private static final String ICON_KEY = "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><circle cx=\"8\" cy=\"12\" r=\"4\"/><path d=\"M12 12h9M18 12v3M21 12v2\"/></svg>";
    private static final String ICON_ROUTE = "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><circle cx=\"6\" cy=\"18\" r=\"2\"/><circle cx=\"18\" cy=\"6\" r=\"2\"/><path d=\"M8 18h6a4 4 0 0 0 0-8h-4a4 4 0 0 1 0-8h6\"/></svg>";

    private String pending(Session s) {
        return userBar(s) + """
                <section class="card">
                  <h2>Waiting for approval</h2>
                  <p>Your account is set up, but it isn't approved for VPN access yet. The administrator approves accounts
                     by adding them to the <code>%s</code> group.</p>
                  <p>Once you've been approved, <strong>sign out and sign in again</strong> to add your devices.</p>
                </section>
                """.formatted(esc(cfg.requiredGroup()));
    }

    private String dashboard(Session s, ServerAdmin.Added added, String error) throws IOException {
        StringBuilder b = new StringBuilder(userBar(s));
        if (error != null) b.append("<div class=\"banner err\">").append(esc(error)).append("</div>");
        if (added != null) {
            b.append("""
                    <section class="card ok">
                      <h2>%s added</h2>
                      <p>Its VPN address is <code>%s</code>. On that device, paste this invite into <code>vpnit ui</code>
                         (the same page where you generated the key), choose what goes through the VPN, then <strong>Save</strong>
                         and <strong>Connect</strong>.</p>
                      <div class="invite">%s</div>
                      <p class="muted">The invite contains no secret: your device keeps its own private key.</p>
                    </section>
                    """.formatted(esc(added.name()), esc(added.address()), esc(added.invite().encode())));
        }

        List<PeerStore.Row> mine = ServerAdmin.devicesOf(cfg.serverConfig(), s.subject());
        Map<String, ServerAdmin.Client> live = new HashMap<>();
        for (ServerAdmin.Client c : ServerAdmin.list(cfg.serverConfig()).clients()) live.put(c.publicKey(), c);

        b.append("<section class=\"card\"><h2>Your devices <span class=\"muted\">(")
                .append(mine.size()).append(" of ").append(cfg.maxDevices()).append(")</span></h2>");
        if (mine.isEmpty()) {
            b.append("<p class=\"muted\">No devices yet.</p>");
        } else {
            b.append("<div class=\"tablewrap\"><table><thead><tr><th>Device</th><th>VPN address</th><th>Last connected</th><th>Added</th><th></th></tr></thead><tbody>");
            for (PeerStore.Row r : mine) {
                ServerAdmin.Client c = live.get(r.publicKey());
                String seen = c == null || c.handshakeSecondsAgo() == null ? "–" : c.handshakeSecondsAgo() < 0 ? "never" : ago(c.handshakeSecondsAgo());
                b.append("<tr><td>").append(esc(r.name())).append("</td><td class=\"m\">").append(esc(r.allowedIps().replace("/32", "")))
                        .append("</td><td>").append(esc(seen)).append("</td><td>").append(esc(date(r.createdAt())))
                        .append("</td><td><form method=\"post\" action=\"/devices/remove\">")
                        .append("<input type=\"hidden\" name=\"csrf\" value=\"").append(esc(s.csrf())).append("\">")
                        .append("<input type=\"hidden\" name=\"publicKey\" value=\"").append(esc(r.publicKey())).append("\">")
                        .append("<button class=\"link\" type=\"submit\">Remove</button></form></td></tr>");
            }
            b.append("</tbody></table></div>");
        }
        b.append("</section>");

        if (mine.size() < cfg.maxDevices()) {
            b.append("""
                    <section class="card">
                      <h2>Add a device</h2>
                      <ol class="steps">
                        <li>On the device, install vpnit and start it (the last line opens a link to click):%s</li>
                        <li>Under <strong>Your key</strong>, click <strong>Generate my key</strong>, then <strong>Copy</strong>.</li>
                        <li>Paste the key here and give the device a name.</li>
                      </ol>
                      <form method="post" action="/devices" class="form">
                        <input type="hidden" name="csrf" value="%s">
                        <label for="name">Device name <span class="muted">letters, digits and -, e.g. laptop</span>
                          <input id="name" name="name" maxlength="16" required pattern="[A-Za-z0-9-]{1,16}" autocomplete="off"></label>
                        <label for="publicKey">Public key <span class="muted">from "Your key" in vpnit ui</span>
                          <input id="publicKey" name="publicKey" required autocomplete="off" spellcheck="false" class="m"></label>
                        <button type="submit">Add device</button>
                      </form>
                    </section>
                    """.formatted(installSteps(), esc(s.csrf())));
        }
        return b.toString();
    }

    private String userBar(Session s) {
        return """
                <div class="userbar"><span>Signed in as <strong>%s</strong></span>
                  <form method="post" action="/logout"><input type="hidden" name="csrf" value="%s"><button class="link" type="submit">Sign out</button></form>
                </div>
                """.formatted(esc(s.email() == null ? "your account" : s.email()), esc(s.csrf()));
    }

    private void page(HttpExchange ex, int status, String title, String body) throws IOException {
        String html = """
                <!doctype html>
                <html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
                <title>%s · vpnit</title>
                <style>
                  :root { --ink:#1c1b18; --paper:#f7f1e3; --paper2:#efe7d3; --muted:#5f5a4e; --mint:#63e0b8; --yellow:#f7c948;
                          --amber:#8f6200; --bad:#b3261e; --night:#0b2730;
                          --serif: Georgia, "Iowan Old Style", "Times New Roman", serif;
                          --mono: ui-monospace, Menlo, Consolas, monospace; --sans: system-ui, -apple-system, "Segoe UI", Roboto, Ubuntu, sans-serif; }
                  * { box-sizing: border-box; }
                  html { background: var(--night); }
                  body { margin:0; min-height:100vh; color:var(--ink); font:15px/1.55 var(--sans);
                         background:
                           radial-gradient(60%% 45%% at 50%% 0%%, rgba(120,200,190,.55), transparent 70%%),
                           radial-gradient(40%% 35%% at 15%% 60%%, rgba(40,110,110,.45), transparent 70%%),
                           radial-gradient(45%% 40%% at 90%% 85%%, rgba(30,80,100,.5), transparent 70%%),
                           linear-gradient(180deg, #24525a 0%%, #12343d 45%%, var(--night) 100%%); background-attachment: fixed; }
                  .top { max-width: 1040px; margin: 0 auto; padding: 18px 20px 0; display:flex; justify-content:space-between; align-items:center; }
                  .brand { font: 800 24px var(--sans); color:#fff; text-decoration:none; letter-spacing:-0.02em; }
                  .brand span { color: var(--mint); }
                  .top a.button { box-shadow: 2px 2px 0 var(--ink); padding: 7px 14px; font-size:14px; }
                  main { max-width: 1040px; margin: 0 auto; padding: 22px 20px 48px; display: grid; gap: 22px; }
                  .card { background:var(--paper); border:2px solid var(--ink); border-radius:16px; padding:22px; display:grid; gap:12px;
                          min-width:0; align-content:start; box-shadow: 4px 4px 0 var(--ink); }
                  .card.ok { background: #e6f8ee; }
                  h1, h2, h3 { margin:0; } h2 { font-size:18px; } h3 { font-size:16px; } p { margin:0; }
                  .muted { color:var(--muted); font-size:13px; font-weight:400; }
                  code, .m { font-family: var(--mono); font-size: 13px; }
                  em { font-style: italic; color: var(--amber); }
                  .steps { margin:0; padding-left: 20px; display:grid; gap:6px; }
                  a.button, button { display:inline-grid; justify-self:start; align-content:center; text-align:center; font:700 15px var(--sans);
                          padding:11px 20px; border-radius:12px; background:var(--mint); color:var(--ink); border:2px solid var(--ink);
                          box-shadow: 3px 3px 0 var(--ink); text-decoration:none; cursor:pointer; }
                  a.button:active, button:active { transform: translate(2px, 2px); box-shadow: 1px 1px 0 var(--ink); }
                  a.button.yellow { background: var(--yellow); } a.button.paper { background: var(--paper); }
                  a.button.big { font-size:18px; padding:14px 20px; width:100%%; }
                  a.button small { display:block; font-size:12px; font-weight:600; opacity:.75; }
                  button.link { background:none; border:none; box-shadow:none; color:var(--amber); padding:0; font-weight:700; }
                  .userbar { display:flex; justify-content:space-between; align-items:center; gap:12px; flex-wrap:wrap; font-size:14px; color:#fff; }
                  .userbar form { margin:0; } .userbar button.link { color: var(--yellow); }
                  .form { display:grid; gap:12px; } label { display:grid; gap:5px; font-weight:700; font-size:14px; }
                  input { font: 14px var(--sans); padding:10px 12px; border-radius:10px; border:2px solid var(--ink); background:#fffdf7; color:var(--ink); width:100%%; }
                  .tablewrap { overflow-x:auto; } table { border-collapse:collapse; width:100%%; font-size:14px; }
                  th, td { text-align:left; padding:8px 12px 8px 0; border-bottom:1px solid #d8ceb6; white-space:nowrap; }
                  th { font-size:12px; text-transform:uppercase; letter-spacing:.06em; color:var(--muted); }
                  td form { margin:0; }
                  pre.cmd { margin:0; font: 13px/1.6 var(--mono); background: var(--ink); color: #e9f7ef; border-radius:10px; padding:12px 14px;
                          overflow-x:auto; white-space:pre; }
                  li pre.cmd, li p { margin-top:8px; }
                  .invite { font: 13px/1.5 var(--mono); background:#fffdf7; border:2px dashed var(--ink); border-radius:10px; padding:12px; overflow-wrap:anywhere; user-select:all; }
                  .banner.err { background:#fde8e6; border:2px solid var(--ink); box-shadow: 3px 3px 0 var(--ink); color:var(--bad); border-radius:12px; padding:12px 14px; font-weight:600; }
                  a { color: var(--amber); }

                  .hero { grid-template-columns: 1.5fr 1fr; gap: 24px; align-items: center; padding: 28px; }
                  .hero-text { display:grid; gap:12px; }
                  .hero-actions { display:grid; gap:14px; }
                  .eyebrow { font-size:13px; font-weight:700; letter-spacing:.08em; text-transform:uppercase; color:var(--amber); }
                  .hero h1 { font: 400 clamp(28px, 4.4vw, 40px)/1.12 var(--serif); letter-spacing:-0.01em; }
                  .chips { display:grid; grid-template-columns: repeat(3, 1fr); gap:10px; margin-top:6px; }
                  .chip { border:2px solid var(--ink); border-radius:12px; padding:8px 12px; background:var(--paper2); display:grid; }
                  .chip b { font-size:19px; } .chip span { font-size:12px; color:var(--muted); }
                  .grid3 { display:grid; gap:22px; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); }
                  .grid4 { display:grid; gap:22px; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); }
                  .badge { width:40px; height:40px; border:2px solid var(--ink); border-radius:10px; display:grid; place-items:center; }
                  .badge svg { width:22px; height:22px; fill:none; stroke:var(--ink); stroke-width:2; stroke-linecap:round; stroke-linejoin:round; }
                  .b1 { background: var(--mint); } .b2 { background: var(--yellow); } .b3 { background: #9fd8f5; }
                  .tag { font-size:12px; font-weight:800; letter-spacing:.08em; text-transform:uppercase; color:var(--amber); }
                  .section { display:grid; gap:14px; }
                  .title { font: 400 30px/1.15 var(--serif); color:#fff; } .title em { color: var(--yellow); }
                  .card .title { color: var(--ink); } .card .title em { color: var(--amber); }
                  .num { font: 800 13px var(--mono); background: var(--ink); color: var(--paper); border-radius:8px; padding:3px 8px; justify-self:start; }
                  .faq { margin:0; display:grid; gap:4px; } .faq dt { font-weight:700; margin-top:10px; } .faq dt:first-child { margin-top:0; }
                  .faq dd { margin:0; color:var(--muted); }
                  .closing { justify-items:center; text-align:center; padding: 30px 22px; }
                  .closing .actions a.button { justify-self:center; }
                  .actions { display:flex; gap:12px; flex-wrap:wrap; justify-content:center; }
                  footer { max-width:1040px; margin:0 auto; padding: 0 20px 36px; color: rgba(255,255,255,.7); font-size:13px; }
                  @media (max-width: 720px) { .hero { grid-template-columns: 1fr; padding:22px; } .chips { grid-template-columns: 1fr 1fr 1fr; gap:8px; }
                    .chip { padding:6px 8px; } .chip b { font-size:16px; } }
                  @media (prefers-reduced-motion: reduce) { a.button:active, button:active { transform:none; } }
                </style></head>
                <body>
                <nav class="top"><a class="brand" href="/">vpn<span>it</span></a>%s</nav>
                <main>
                %s
                </main>
                <footer>vpnit · a userspace VPN written in Java · private keys never leave your devices</footer>
                </body></html>
                """.formatted(esc(title), session(ex) == null ? "<a class=\"button paper\" href=\"/login\">Sign in</a>" : "", body);
        UiServer.send(ex, status, "text/html; charset=utf-8", html);
    }

    private static String ago(long s) {
        if (s < 60) return s + " s ago";
        if (s < 3600) return s / 60 + " min ago";
        if (s < 86400) return s / 3600 + " h ago";
        return s / 86400 + " days ago";
    }

    private static String date(String iso) {
        return iso == null ? "–" : iso.replace("T", " ").replace("Z", " UTC");
    }

    static String esc(String s) {
        if (s == null) return "";
        StringBuilder b = new StringBuilder(s.length());
        for (char c : s.toCharArray()) {
            switch (c) {
                case '<' -> b.append("&lt;");
                case '>' -> b.append("&gt;");
                case '&' -> b.append("&amp;");
                case '"' -> b.append("&quot;");
                case '\'' -> b.append("&#39;");
                default -> b.append(c);
            }
        }
        return b.toString();
    }
}
