package vpnit;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import vpnit.crypto.Keys;

import java.net.ServerSocket;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.*;

/** The sign-up site end to end: a fake Cognito, a real config + SQLite database, no running VPN. */
class JoinServerTest {
    @TempDir
    Path dir;
    Path conf;
    FakeIdp idp;
    JoinServer web;
    Path app;
    String base;
    final HttpClient http = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();

    @BeforeEach
    void setUp() throws Exception {
        conf = dir.resolve("server.conf");
        Files.writeString(conf, """
                [Interface]
                PrivateKey = %s
                Address = 10.99.0.1/24
                ListenPort = 51820
                Name = vpnit-test0
                PublicEndpoint = vpn.example.com:51820
                Database = peers.db
                """.formatted(Keys.encode(Keys.generatePrivateKey())));
        idp = new FakeIdp();
        int port;
        try (ServerSocket s = new ServerSocket(0)) {
            port = s.getLocalPort();
        }
        base = "http://127.0.0.1:" + port;
        WebConfig cfg = WebConfig.parse("""
                [Web]
                PublicUrl = %s/
                Listen = 127.0.0.1:%d
                Issuer = %s
                ClientId = %s
                ClientSecret = %s
                RequiredGroup = vpn-users
                MaxDevices = 2
                ServerConfig = %s
                """.formatted(base, port, idp.issuer, FakeIdp.CLIENT_ID, FakeIdp.CLIENT_SECRET, conf));
        Oidc oidc = new Oidc(cfg.issuer(), cfg.clientId(), cfg.clientSecret(), HttpClient.newHttpClient(), Instant::now);
        app = dir.resolve("fake-vpnit-binary");
        Files.write(app, "\u007fELF pretend binary".getBytes(StandardCharsets.UTF_8));
        web = JoinServer.start(cfg, oidc, Instant::now, app);
    }

    @AfterEach
    void tearDown() {
        if (web != null) web.close();
        if (idp != null) idp.close();
    }

    /** One browser: keeps its cookies. */
    final class Browser {
        String cookies = "";

        HttpResponse<String> get(String path) throws Exception {
            var b = HttpRequest.newBuilder(URI.create(base + path)).GET();
            if (!cookies.isEmpty()) b.header("Cookie", cookies);
            return keep(http.send(b.build(), HttpResponse.BodyHandlers.ofString()));
        }

        HttpResponse<String> postFrom(String origin, String path, String... kv) throws Exception {
            StringBuilder f = new StringBuilder();
            for (int i = 0; i < kv.length; i += 2) {
                if (!f.isEmpty()) f.append('&');
                f.append(kv[i]).append('=').append(URLEncoder.encode(kv[i + 1], StandardCharsets.UTF_8));
            }
            var b = HttpRequest.newBuilder(URI.create(base + path))
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofString(f.toString()));
            if (origin != null) b.header("Origin", origin);
            if (!cookies.isEmpty()) b.header("Cookie", cookies);
            return keep(http.send(b.build(), HttpResponse.BodyHandlers.ofString()));
        }

        HttpResponse<String> post(String path, String... kv) throws Exception {
            return postFrom(base, path, kv);
        }

        private HttpResponse<String> keep(HttpResponse<String> r) {
            for (String sc : r.headers().allValues("Set-Cookie")) {
                String pair = sc.substring(0, sc.indexOf(';'));
                String name = pair.substring(0, pair.indexOf('='));
                List<String> rest = new java.util.ArrayList<>(List.of(cookies.isEmpty() ? new String[0] : cookies.split("; ")));
                rest.removeIf(c -> c.startsWith(name + "="));
                if (!sc.contains("Max-Age=0")) rest.add(pair);
                cookies = String.join("; ", rest);
            }
            return r;
        }

        /** Sign in through the fake user pool, as the browser would follow the redirects. */
        HttpResponse<String> signIn(String sub, String email, List<String> groups) throws Exception {
            var r = get("/login");
            assertEquals(303, r.statusCode());
            String authorize = r.headers().firstValue("Location").orElseThrow();
            assertTrue(authorize.startsWith(idp.base() + "/oauth2/authorize?"), authorize);
            var q = FakeIdp.query(URI.create(authorize).getRawQuery());
            assertEquals(base + "/callback", q.get("redirect_uri"));
            String code = idp.approve(authorize, sub, email, groups);
            var cb = get("/callback?code=" + code + "&state=" + q.get("state"));
            assertEquals(303, cb.statusCode(), cb.body());
            return get("/");
        }

        String csrf() throws Exception {
            Matcher m = Pattern.compile("name=\"csrf\" value=\"([^\"]+)\"").matcher(get("/").body());
            assertTrue(m.find());
            return m.group(1);
        }
    }

    static String newKey() {
        return Keys.encode(Keys.publicKey(Keys.generatePrivateKey()));
    }

    @Test
    void landingPageAndHeaders() throws Exception {
        var r = new Browser().get("/");
        assertEquals(200, r.statusCode());
        assertTrue(r.body().contains("Sign in or create an account"));
        String csp = r.headers().firstValue("Content-Security-Policy").orElseThrow();
        assertTrue(csp.contains("default-src 'none'") && csp.contains("script-src 'self'"), csp);
        assertFalse(csp.contains("unsafe-inline"), csp);
        assertTrue(r.body().contains("<script type=\"module\" src=\"/polymorph/polymorph.js\"></script>"));
        assertFalse(r.body().contains("<style"), "the theme styles the page");
        var poly = new Browser().get("/polymorph/polymorph.css");
        assertEquals(200, poly.statusCode());
        assertTrue(poly.headers().firstValue("Content-Type").orElseThrow().startsWith("text/css"));
        assertEquals(404, new Browser().get("/polymorph/../healthz.js").statusCode());
        assertEquals("DENY", r.headers().firstValue("X-Frame-Options").orElseThrow());
        assertEquals(200, new Browser().get("/healthz").statusCode());
        var head = http.send(HttpRequest.newBuilder(URI.create(base + "/favicon.ico")).method("HEAD", HttpRequest.BodyPublishers.noBody()).build(),
                HttpResponse.BodyHandlers.ofString());
        assertEquals(404, head.statusCode(), "HEAD gets a status, not an error");
    }

    @Test
    void offersTheAppWithItsChecksum() throws Exception {
        var page = new Browser().get("/");
        String sha = java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(app)));
        assertTrue(page.body().contains(sha + "  /tmp/vpnit\" | sha256sum -c"), page.body());
        assertTrue(page.body().contains("curl -fLo /tmp/vpnit " + base + JoinServer.DOWNLOAD_PATH));
        var r = http.send(HttpRequest.newBuilder(URI.create(base + JoinServer.DOWNLOAD_PATH)).build(), HttpResponse.BodyHandlers.ofByteArray());
        assertEquals(200, r.statusCode());
        assertArrayEquals(Files.readAllBytes(app), r.body());
        assertTrue(r.headers().firstValue("Content-Disposition").orElseThrow().contains("vpnit"));
    }

    @Test
    void wrongHostIsRefused() throws Exception {
        // same server, but reached as "localhost" instead of the configured public name
        var r = http.send(HttpRequest.newBuilder(URI.create(base.replace("127.0.0.1", "localhost") + "/")).build(),
                HttpResponse.BodyHandlers.ofString());
        assertEquals(400, r.statusCode());
    }

    @Test
    void notInTheGroupMeansWaitingForApproval() throws Exception {
        Browser b = new Browser();
        var home = b.signIn("sub-carol", "carol@example.com", List.of());
        assertTrue(home.body().contains("Waiting for approval"), home.body());
        assertTrue(home.body().contains("carol@example.com"));
        var add = b.post("/devices", "csrf", b.csrf(), "name", "laptop", "publicKey", newKey());
        assertEquals(403, add.statusCode());
        assertTrue(ServerAdmin.devicesOf(conf, "sub-carol").isEmpty());
    }

    @Test
    void memberAddsDevicesUpToTheLimitAndRemovesThem() throws Exception {
        Browser alice = new Browser();
        var home = alice.signIn("sub-alice", "Alice@Example.com", List.of("vpn-users"));
        assertTrue(home.body().contains("Add a device"), home.body());
        String csrf = alice.csrf();

        String key1 = newKey();
        var r = alice.post("/devices", "csrf", csrf, "name", "laptop", "publicKey", key1);
        assertEquals(200, r.statusCode());
        assertTrue(r.body().contains("alice-laptop added"), r.body());
        Matcher inv = Pattern.compile("(vpnit1:[A-Za-z0-9_-]+)").matcher(r.body());
        assertTrue(inv.find());
        Invite invite = Invite.decode(inv.group(1));
        assertNull(invite.clientPrivateKey(), "the invite never carries a private key");
        assertEquals("10.99.0.2/24", invite.address());
        assertEquals("vpn.example.com:51820", invite.endpoint());

        // bad input is reported on the page, nothing stored
        assertTrue(alice.post("/devices", "csrf", csrf, "name", "lap top", "publicKey", newKey()).body().contains("A device name may"));
        assertTrue(alice.post("/devices", "csrf", csrf, "name", "phone", "publicKey", "nope").body().contains("isn&#39;t a vpnit public key"));
        assertTrue(alice.post("/devices", "csrf", csrf, "name", "phone", "publicKey", key1).body().contains("already belongs"));

        assertTrue(alice.post("/devices", "csrf", csrf, "name", "phone", "publicKey", newKey()).body().contains("alice-phone added"));
        var full = alice.post("/devices", "csrf", csrf, "name", "tablet", "publicKey", newKey());
        assertTrue(full.body().contains("You already have 2 devices"), full.body());
        assertFalse(full.body().contains("Add a device"), "no add form once at the limit");

        List<PeerStore.Row> rows = ServerAdmin.devicesOf(conf, "sub-alice");
        assertEquals(2, rows.size());
        assertEquals("Alice@Example.com", rows.getFirst().ownerEmail());

        // another member can't remove alice's device
        Browser bob = new Browser();
        bob.signIn("sub-bob", "bob@example.com", List.of("vpn-users"));
        assertEquals(403, bob.post("/devices/remove", "csrf", bob.csrf(), "publicKey", key1).statusCode());

        var rm = alice.post("/devices/remove", "csrf", csrf, "publicKey", key1);
        assertEquals(303, rm.statusCode());
        assertEquals(1, ServerAdmin.devicesOf(conf, "sub-alice").size());
        assertTrue(alice.get("/").body().contains("Add a device"), "room for one more");

        assertTrue(alice.post("/devices", "csrf", csrf, "name", "Phone", "publicKey", newKey()).body().contains("already have a device called phone"));

        // a different alice@ gets a distinct name
        Browser other = new Browser();
        other.signIn("zz99-other", "alice@other.example", List.of("vpn-users"));
        assertTrue(other.post("/devices", "csrf", other.csrf(), "name", "phone", "publicKey", newKey()).body().contains("alice.zz99-phone added"));

        // the admin's CLI path: remove everything of a user by email
        assertEquals(List.of("alice-phone"), ServerAdmin.removeAllOf(conf, "alice@example.com"));
    }

    @Test
    void formsNeedCsrfTokenAndSameOrigin() throws Exception {
        Browser b = new Browser();
        b.signIn("sub-dan", "dan@example.com", List.of("vpn-users"));
        String csrf = b.csrf();
        assertEquals(403, b.post("/devices", "csrf", "wrong", "name", "laptop", "publicKey", newKey()).statusCode());
        assertEquals(403, b.postFrom("https://evil.example", "/devices", "csrf", csrf, "name", "laptop", "publicKey", newKey()).statusCode());
        assertEquals(403, b.postFrom(null, "/devices", "csrf", csrf, "name", "laptop", "publicKey", newKey()).statusCode(),
                "no Origin and no Referer");
        assertTrue(ServerAdmin.devicesOf(conf, "sub-dan").isEmpty());
        assertEquals(401, new Browser().post("/devices", "csrf", csrf, "name", "laptop", "publicKey", newKey()).statusCode(),
                "no session");
    }

    @Test
    void callbackChecksStateAndItsCookie() throws Exception {
        Browser b = new Browser();
        var r = b.get("/login");
        String authorize = r.headers().firstValue("Location").orElseThrow();
        String state = FakeIdp.query(URI.create(authorize).getRawQuery()).get("state");
        String code = idp.approve(authorize, "sub-eve", "eve@example.com", List.of("vpn-users"));

        // a different browser (no login cookie) can't complete someone else's sign-in
        assertEquals(400, new Browser().get("/callback?code=" + code + "&state=" + state).statusCode());
        assertEquals(400, b.get("/callback?code=" + code + "&state=other").statusCode());
        assertEquals(0, idp.tokenRequests, "nothing was sent to the token endpoint");

        assertEquals(303, b.get("/callback?code=" + code + "&state=" + state).statusCode());
        assertEquals(400, b.get("/callback?code=" + code + "&state=" + state).statusCode(), "state is single-use");
        assertEquals(400, new Browser().get("/callback?error=access_denied&error_description=nope").statusCode());
    }

    @Test
    void signOutEndsTheSession() throws Exception {
        Browser b = new Browser();
        b.signIn("sub-fay", "fay@example.com", List.of("vpn-users"));
        String csrf = b.csrf();
        String old = b.cookies;
        var r = b.post("/logout", "csrf", csrf);
        assertEquals(303, r.statusCode());
        assertTrue(r.headers().firstValue("Location").orElseThrow().startsWith(idp.base() + "/logout?client_id="));
        Browser replay = new Browser();
        replay.cookies = old;
        assertTrue(replay.get("/").body().contains("Sign in or create an account"), "the old cookie no longer works");
    }
}
