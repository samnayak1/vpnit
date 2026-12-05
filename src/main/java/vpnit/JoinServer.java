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

    private JoinServer(WebConfig cfg, Oidc oidc, Supplier<Instant> now, HttpServer http) {
        this.cfg = cfg;
        this.oidc = oidc;
        this.now = now;
        this.http = http;
        // __Host- cookies must be Secure, Path=/ and have no Domain: they can't be set or read by other subdomains.
        this.sessionCookie = cfg.secure() ? "__Host-vpnit" : "vpnit";
        this.loginCookie = cfg.secure() ? "__Host-vpnit-login" : "vpnit-login";
    }

    static JoinServer start(WebConfig cfg, Oidc oidc, Supplier<Instant> now) throws IOException {
        int i = cfg.listen().lastIndexOf(':');
        if (i <= 0) throw new IllegalArgumentException("Listen must be HOST:PORT, e.g. 127.0.0.1:3000");
        String host = cfg.listen().substring(0, i).replace("[", "").replace("]", "");
        int port = Integer.parseInt(cfg.listen().substring(i + 1));
        HttpServer http = HttpServer.create(new InetSocketAddress(InetAddress.ofLiteral(host), port), 64);
        JoinServer s = new JoinServer(cfg, oidc, now, http);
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
                <section class="hero">
                  <h1>A small, private VPN</h1>
                  <p class="lead">Connect your devices to one server you can trust. With the full tunnel on, websites see the
                     server's address instead of yours, and everything between you and the server is encrypted.</p>
                  <div class="actions">
                    <a class="button" href="/login">Sign in or create an account</a>
                    <a class="button ghost" href="#how">How it works</a>
                  </div>
                </section>

                <section class="grid3">
                  <div class="card"><h2>Modern encryption</h2>
                    <p>A Noise handshake with Curve25519 keys and ChaCha20 Poly1305 for every packet: the same building
                       blocks WireGuard uses.</p></div>
                  <div class="card"><h2>Your key stays with you</h2>
                    <p>Each device makes its own key pair. Only the public half is ever sent here, so this site never
                       holds anything that could unlock your traffic.</p></div>
                  <div class="card"><h2>You choose the route</h2>
                    <p>Send all your traffic through the VPN, or only traffic for the VPN network. Switch any time
                       from the app on your device.</p></div>
                </section>

                <section class="card" id="how">
                  <h2>How it works</h2>
                  <ol class="steps big">
                    <li><strong>Create an account.</strong> Sign up with your email address and confirm it.</li>
                    <li><strong>Get approved.</strong> The administrator approves new accounts by hand.</li>
                    <li><strong>Add your devices.</strong> On each device, run <code>sudo vpnit ui</code>, click
                        <strong>Generate my key</strong> and paste the key here. You can add up to %d devices.</li>
                    <li><strong>Connect.</strong> Paste the invite this site gives you into <code>vpnit ui</code>, then
                        click <strong>Connect</strong>.</li>
                  </ol>
                </section>

                <section class="card">
                  <h2>Good to know</h2>
                  <dl class="faq">
                    <dt>Which devices work?</dt>
                    <dd>Linux, including WSL2 on Windows. With WSL2, only programs running inside WSL use the VPN.</dd>
                    <dt>What does this site keep?</dt>
                    <dd>Your email address, and for each device its name, public key, VPN address and when it was added.</dd>
                    <dt>Can I remove a device?</dt>
                    <dd>Yes. Sign in and click <strong>Remove</strong> next to it. It is cut off at once.</dd>
                  </dl>
                </section>

                <section class="cta">
                  <a class="button" href="/login">Sign in or create an account</a>
                </section>
                """.formatted(cfg.maxDevices());
    }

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
                        <li>On the device, install vpnit and run <code>sudo vpnit ui</code>. Open the link it prints.</li>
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
                    """.formatted(esc(s.csrf())));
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
                  :root { --bg:#f4f6f8; --card:#fff; --fg:#18222c; --muted:#5d6b78; --line:#d4dbe2; --accent:#0d7a6b; --accent-fg:#fff; --bad:#c62828; --field:#fff;
                          --mono: ui-monospace, Menlo, Consolas, monospace; --sans: system-ui, -apple-system, "Segoe UI", Roboto, Ubuntu, sans-serif; }
                  @media (prefers-color-scheme: dark) { :root { --bg:#0f1418; --card:#182027; --fg:#e3e9ee; --muted:#97a5b2; --line:#2f3b46;
                          --accent:#3cc4ad; --accent-fg:#062520; --bad:#ff6b6b; --field:#10171c; color-scheme: dark; } }
                  * { box-sizing: border-box; }
                  body { margin:0; background:var(--bg); color:var(--fg); font:15px/1.55 var(--sans); }
                  main { max-width: 880px; margin: 0 auto; padding: 28px 16px 64px; display: grid; gap: 18px; }
                  header { font: 700 22px var(--mono); } header small { font: 400 13px var(--sans); color: var(--muted); margin-left: 8px; }
                  .card { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:20px; display:grid; gap:12px; min-width:0; align-content:start; }
                  .card.ok { border-color: var(--accent); }
                  h2 { margin:0; font-size:17px; } p { margin:0; } .muted { color:var(--muted); font-size:13px; font-weight:400; }
                  code, .m { font-family: var(--mono); font-size: 13px; }
                  .steps { margin:0; padding-left: 20px; display:grid; gap:4px; }
                  a.button, button { display:inline-block; justify-self:start; font:600 14px var(--sans); padding:10px 18px; border-radius:8px;
                          background:var(--accent); color:var(--accent-fg); border:1px solid var(--accent); text-decoration:none; cursor:pointer; }
                  button.link { background:none; border:none; color:var(--accent); padding:0; font-weight:600; }
                  .userbar { display:flex; justify-content:space-between; align-items:center; gap:12px; flex-wrap:wrap; font-size:14px; }
                  .userbar form { margin:0; }
                  .form { display:grid; gap:12px; } label { display:grid; gap:5px; font-weight:600; font-size:14px; }
                  input { font: 14px var(--sans); padding:9px 10px; border-radius:8px; border:1px solid var(--line); background:var(--field); color:var(--fg); width:100%%; }
                  .tablewrap { overflow-x:auto; } table { border-collapse:collapse; width:100%%; font-size:14px; }
                  th, td { text-align:left; padding:8px 12px 8px 0; border-bottom:1px solid var(--line); white-space:nowrap; }
                  th { font-size:12px; text-transform:uppercase; letter-spacing:.05em; color:var(--muted); }
                  td form { margin:0; }
                  .invite { font: 13px/1.5 var(--mono); background:var(--field); border:1px solid var(--line); border-radius:8px; padding:10px; overflow-wrap:anywhere; user-select:all; }
                  .banner.err { border:1px solid var(--bad); color:var(--bad); border-radius:10px; padding:12px 14px; }
                  a { color: var(--accent); }
                  .hero { padding: 28px 4px 8px; display:grid; gap:14px; }
                  .hero h1 { margin:0; font-size: clamp(28px, 6vw, 40px); line-height:1.15; letter-spacing:-0.01em; }
                  .lead { font-size:17px; color:var(--muted); max-width: 60ch; }
                  .actions { display:flex; gap:12px; flex-wrap:wrap; }
                  a.button.ghost { background:none; color:var(--accent); }
                  .grid3 { display:grid; gap:18px; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); }
                  .steps.big { gap:10px; }
                  .faq { margin:0; display:grid; gap:4px; } .faq dt { font-weight:600; margin-top:8px; } .faq dd { margin:0; color:var(--muted); }
                  .cta { display:grid; justify-items:center; padding: 8px 0 16px; } .cta a.button { justify-self:center; }
                </style></head>
                <body><main><header>vpnit<small>join</small></header>
                %s
                </main></body></html>
                """.formatted(esc(title), body);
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
