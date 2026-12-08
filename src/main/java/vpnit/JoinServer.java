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
            // No form-action: signing out redirects to the identity provider.
            h.set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                    + "font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'");
            if (cfg.secure()) h.set("Strict-Transport-Security", "max-age=31536000");

            if (!cfg.host().equalsIgnoreCase(ex.getRequestHeaders().getFirst("Host"))) {
                UiServer.send(ex, 400, "text/plain", "unexpected Host header");
                return;
            }
            String path = ex.getRequestURI().getPath();
            if (Assets.servePolymorph(ex, path)) return;
            String route = ex.getRequestMethod() + " " + path;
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
                    default -> page(ex, 404, "Not found", notice("Not found", "There's nothing here.", false));
                }
            } catch (Refused r) {
                page(ex, r.status, "Something went wrong", notice("Something went wrong", r.getMessage(), true));
            } catch (IOException | RuntimeException e) {
                Log.warn("web: %s %s failed: %s", ex.getRequestMethod(), path, e);
                page(ex, 500, "Something went wrong",
                        notice("Something went wrong", "The server couldn't complete that. Try again in a moment.", true));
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
            return "<poly-text>Ask the administrator for the vpnit app for Linux.</poly-text>";
        }
        String url = cfg.origin() + DOWNLOAD_PATH;
        return """
                <poly-stack gap="3">
                  <poly-text>Linux on x86_64 (Ubuntu 22.04 or newer, Debian 12, Fedora, WSL2). In a terminal on the device:</poly-text>
                  <poly-code-block language="bash" copyable copy-label="Copy the commands" copied-label="Copied" label="Install commands">curl -fLo /tmp/vpnit %s
                echo "%s  /tmp/vpnit" | sha256sum -c
                sudo install -m 0755 /tmp/vpnit /usr/local/bin/vpnit
                sudo vpnit ui</poly-code-block>
                  <poly-text size="sm" tone="secondary">The second line checks the download: it must print <poly-code>/tmp/vpnit: OK</poly-code>.
                    Stop if it doesn't. Or <poly-link href="%s">download it with your browser</poly-link>.</poly-text>
                </poly-stack>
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
            page(ex, 200, "Your devices", dashboard(s, null, null, "", ""));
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
        page(ex, 200, "Your devices", added != null ? dashboard(s, added, null, "", "") : dashboard(s, null, error, label, key));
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

    // Pages are built from Polymorph elements (poly-*), served from /polymorph/ by this server: the theme decides
    // every colour and size, so there's no CSS here. Forms stay plain HTML forms, so nothing needs page scripts.

    /** The home page for visitors who aren't signed in: what vpnit is, how joining works, and the sign-in button. */
    private String landing() {
        return """
                <poly-hero title="vpnit, a small private VPN" lede="Open sign up · approved by hand · up to %1$d devices each.">
                  <poly-inline slot="actions" gap="3" wrap>
                    <poly-link href="/login" variant="button" button-variant="solid" size="lg">Sign in or create an account</poly-link>
                    <poly-link href="#how" variant="button" button-variant="outline" size="lg">How it works</poly-link>
                  </poly-inline>
                </poly-hero>

                <poly-grid columns="3" gap="5">
                  <poly-card title="Modern and fast" description="Encryption">
                    <poly-icon slot="leading" name="locked"></poly-icon>
                    <poly-text>A Noise handshake with Curve25519 keys and ChaCha20 Poly1305 for every packet: the same building
                      blocks WireGuard uses.</poly-text>
                  </poly-card>
                  <poly-card title="Yours stays with you" description="Keys">
                    <poly-icon slot="leading" name="key"></poly-icon>
                    <poly-text>Each device makes its own key pair. Only the public half is ever sent here, so this site never
                      holds anything that could unlock your traffic.</poly-text>
                  </poly-card>
                  <poly-card title="You choose the route" description="Routing">
                    <poly-icon slot="leading" name="network"></poly-icon>
                    <poly-text>Send all your traffic through the VPN, or only traffic for the VPN network. Switch any time
                      from the app on your device.</poly-text>
                  </poly-card>
                </poly-grid>

                <poly-stack gap="4">
                  <poly-heading id="how">How it works</poly-heading>
                  <poly-grid columns="4" gap="4">
                    <poly-card size="sm" title="1. Create an account" heading-level="3">
                      <poly-text size="sm" tone="secondary">Sign up with your email address and confirm it.</poly-text>
                    </poly-card>
                    <poly-card size="sm" title="2. Get approved" heading-level="3">
                      <poly-text size="sm" tone="secondary">The administrator approves new accounts by hand.</poly-text>
                    </poly-card>
                    <poly-card size="sm" title="3. Add your devices" heading-level="3">
                      <poly-text size="sm" tone="secondary">Install the app (below), run <poly-code>sudo vpnit ui</poly-code>,
                        click <strong>Generate my key</strong> and paste the key here.</poly-text>
                    </poly-card>
                    <poly-card size="sm" title="4. Connect" heading-level="3">
                      <poly-text size="sm" tone="secondary">Paste the invite this site gives you into <poly-code>vpnit ui</poly-code>
                        and click <strong>Connect</strong>.</poly-text>
                    </poly-card>
                  </poly-grid>
                </poly-stack>

                <poly-card title="Get the app">%2$s</poly-card>

                <poly-stack gap="4">
                  <poly-heading>Good to know</poly-heading>
                  <poly-accordion type="multiple" items="%3$s"></poly-accordion>
                </poly-stack>
                """.formatted(cfg.maxDevices(), installSteps(), esc(FAQ));
    }

    private static final String FAQ = """
            [{"value":"devices","label":"Which devices work?",
              "content":"Linux, including WSL2 on Windows. With WSL2, only programs running inside WSL use the VPN."},
             {"value":"kept","label":"What does this site keep?",
              "content":"Your email address, and for each device its name, public key, VPN address and when it was added."},
             {"value":"remove","label":"Can I remove a device?",
              "content":"Yes. Sign in and click Remove next to it. It is cut off at once."}]""";

    /** The opener of a signed-in page: its title, who's signed in, and the sign-out button. */
    private String header(Session s, String title, String detail) {
        String who = "Signed in as " + (s.email() == null ? "your account" : s.email()) + (detail == null ? "" : " · " + detail);
        return """
                <poly-page-header title="%s" description="%s">
                  <form slot="actions" method="post" action="/logout">
                    <input type="hidden" name="csrf" value="%s">
                    <poly-button type="submit" variant="outline" tone="neutral" icon="signout" label="Sign out"></poly-button>
                  </form>
                </poly-page-header>
                """.formatted(esc(title), esc(who), esc(s.csrf()));
    }

    private String pending(Session s) {
        return header(s, "Waiting for approval", null) + """
                <poly-card title="Your account isn't approved yet">
                  <poly-icon slot="leading" name="time"></poly-icon>
                  <poly-stack gap="3">
                    <poly-text>Your account is set up, but it isn't approved for VPN access yet. The administrator approves
                      accounts by adding them to the <poly-code>%s</poly-code> group.</poly-text>
                    <poly-text>Once you've been approved, <strong>sign out and sign in again</strong> to add your devices.</poly-text>
                  </poly-stack>
                </poly-card>
                """.formatted(esc(cfg.requiredGroup()));
    }

    /** The signed-in page; after a failed add, {@code label} and {@code key} refill the form so nothing has to be pasted again. */
    private String dashboard(Session s, ServerAdmin.Added added, String error, String label, String key) throws IOException {
        List<PeerStore.Row> mine = ServerAdmin.devicesOf(cfg.serverConfig(), s.subject());
        Map<String, ServerAdmin.Client> live = new HashMap<>();
        for (ServerAdmin.Client c : ServerAdmin.list(cfg.serverConfig()).clients()) live.put(c.publicKey(), c);

        StringBuilder b = new StringBuilder(header(s, "Your devices", mine.size() + " of " + cfg.maxDevices() + " devices"));
        if (error != null) b.append("<poly-alert tone=\"danger\" title=\"The device wasn't added\">").append(esc(error)).append("</poly-alert>");
        if (added != null) {
            b.append("""
                    <poly-card title="%1$s added">
                      <poly-icon slot="leading" name="success"></poly-icon>
                      <poly-stack gap="3">
                        <poly-text>Its VPN address is <poly-code>%2$s</poly-code>. On that device, paste this invite into
                          <poly-code>vpnit ui</poly-code> (the same page where you generated the key), choose what goes through
                          the VPN, then click <strong>Save</strong> and <strong>Connect</strong>.</poly-text>
                        <poly-code-block copyable copy-label="Copy the invite" copied-label="Copied" label="Invite">%3$s</poly-code-block>
                        <poly-text size="sm" tone="secondary">The invite contains no secret: your device keeps its own private key.</poly-text>
                      </poly-stack>
                    </poly-card>
                    """.formatted(esc(added.name()), esc(added.address()), esc(added.invite().encode())));
        }

        b.append("<poly-card title=\"Devices\">");
        if (mine.isEmpty()) {
            b.append("<poly-empty-state icon=\"device\" title=\"No devices yet\" heading-level=\"3\" description=\"Add one below.\"></poly-empty-state>");
        } else {
            b.append("""
                    <poly-table label="Your devices"><poly-table-head><poly-table-row>
                      <poly-table-header>Device</poly-table-header><poly-table-header>VPN address</poly-table-header>
                      <poly-table-header>Last connected</poly-table-header><poly-table-header>Added</poly-table-header>
                      <poly-table-header></poly-table-header>
                    </poly-table-row></poly-table-head><poly-table-body>
                    """);
            for (PeerStore.Row r : mine) {
                ServerAdmin.Client c = live.get(r.publicKey());
                String seen = c == null || c.handshakeSecondsAgo() == null ? "–" : c.handshakeSecondsAgo() < 0 ? "never" : ago(c.handshakeSecondsAgo());
                b.append("""
                        <poly-table-row>
                          <poly-table-cell>%s</poly-table-cell><poly-table-cell><poly-code>%s</poly-code></poly-table-cell>
                          <poly-table-cell>%s</poly-table-cell><poly-table-cell>%s</poly-table-cell>
                          <poly-table-cell><form method="post" action="/devices/remove">
                            <input type="hidden" name="csrf" value="%s"><input type="hidden" name="publicKey" value="%s">
                            <poly-button type="submit" variant="ghost" tone="danger" size="sm" icon="delete" label="Remove"></poly-button>
                          </form></poly-table-cell>
                        </poly-table-row>
                        """.formatted(esc(r.name()), esc(r.allowedIps().replace("/32", "")), esc(seen), esc(date(r.createdAt())),
                        esc(s.csrf()), esc(r.publicKey())));
            }
            b.append("</poly-table-body></poly-table>");
        }
        b.append("</poly-card>");

        if (mine.size() < cfg.maxDevices()) {
            b.append("""
                    <poly-card title="Add a device">
                      <poly-stack gap="5">
                        <poly-stack gap="3">
                          <poly-text><strong>1.</strong> On the device, install vpnit and start it. The last line prints a link to open.</poly-text>
                          %s
                        </poly-stack>
                        <poly-text><strong>2.</strong> Under <strong>Your key</strong>, click <strong>Generate my key</strong>, then <strong>Copy</strong>.</poly-text>
                        <poly-text><strong>3.</strong> Paste the key here and give the device a name.</poly-text>
                        <form method="post" action="/devices">
                          <input type="hidden" name="csrf" value="%s">
                          <poly-stack gap="4">
                            <poly-form-field label="Device name" description="Letters, digits and -, up to 16, e.g. laptop" required>
                              <poly-input name="name" max-length="16" auto-complete="off" default-value="%s"></poly-input>
                            </poly-form-field>
                            <poly-form-field label="Public key" description="From Your key in vpnit ui on the device" required>
                              <poly-input name="publicKey" auto-complete="off" default-value="%s"></poly-input>
                            </poly-form-field>
                            <poly-inline><poly-button type="submit" variant="solid" tone="accent" icon="add" label="Add device"></poly-button></poly-inline>
                          </poly-stack>
                        </form>
                      </poly-stack>
                    </poly-card>
                    """.formatted(installSteps(), esc(s.csrf()), esc(label), esc(key)));
        }
        return b.toString();
    }

    /** A page that only says something: an error, or that there's nothing here. */
    private static String notice(String title, String message, boolean danger) {
        return """
                <poly-page-header title="%s"></poly-page-header>
                <poly-alert tone="%s">%s</poly-alert>
                <poly-inline><poly-link href="/" variant="button" button-variant="outline">Back to the start page</poly-link></poly-inline>
                """.formatted(esc(title), danger ? "danger" : "info", esc(message));
    }

    private void page(HttpExchange ex, int status, String title, String body) throws IOException {
        String html = """
                <!doctype html>
                <html lang="en" data-system="pop" data-palette="verdigris"><head>
                %s<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
                <title>%s · vpnit</title>
                </head>
                <body>
                <poly-stack gap="8" p="6">
                %s
                <poly-text size="sm" tone="secondary">vpnit · a userspace VPN written in Java · private keys never leave your devices</poly-text>
                </poly-stack>
                </body></html>
                """.formatted(Assets.polymorphHead(), esc(title), body);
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
