package vpnit;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import vpnit.crypto.Keys;
import vpnit.engine.Device;
import vpnit.proto.Cidr;

import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/** The web UI's API and its request checks, with a fake connector instead of a real TUN device. */
class UiServerTest {
    @TempDir
    Path dir;
    Path conf;
    UiServer ui;
    final AtomicInteger connects = new AtomicInteger();
    final AtomicInteger closes = new AtomicInteger();
    final HttpClient http = HttpClient.newHttpClient();
    final byte[] serverPub = Keys.publicKey(Keys.generatePrivateKey());

    @BeforeEach
    void start() throws Exception {
        conf = dir.resolve("client.conf");
        ui = UiServer.start(conf, 0, cfg -> {
            connects.incrementAndGet();
            return new UiServer.Connection() {
                public String interfaceName() { return cfg.iface().name(); }
                public List<Device.PeerStats> peerStats() {
                    return List.of(new Device.PeerStats("k", "203.0.113.7:51820", 3, 1000, 2000, true));
                }
                public void close() { closes.incrementAndGet(); }
            };
        });
    }

    @AfterEach
    void stop() {
        ui.close();
    }

    HttpResponse<String> get(String path, String token) throws Exception {
        var b = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + ui.port() + path)).GET();
        if (token != null) b.header("X-Vpnit-Token", token);
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    HttpResponse<String> post(String path, String form) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + ui.port() + path))
                .header("X-Vpnit-Token", ui.token())
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form)).build(), HttpResponse.BodyHandlers.ofString());
    }

    static String enc(String s) {
        return java.net.URLEncoder.encode(s, StandardCharsets.UTF_8);
    }

    @Test
    void servesThePageWithProtectiveHeaders() throws Exception {
        var r = get("/", null);
        assertEquals(200, r.statusCode());
        assertTrue(r.body().contains("<title>vpnit</title>"));
        assertEquals("DENY", r.headers().firstValue("X-Frame-Options").orElseThrow());
        assertTrue(r.headers().firstValue("Content-Security-Policy").orElseThrow().contains("frame-ancestors 'none'"));
        assertTrue(ui.url().contains("#t=" + ui.token()), "token travels in the URL fragment");
    }

    @Test
    void servesItsScriptAndPolymorphWithoutInlineCode() throws Exception {
        String csp = get("/", null).headers().firstValue("Content-Security-Policy").orElseThrow();
        assertTrue(csp.contains("script-src 'self'") && csp.contains("style-src 'self'"), csp);
        assertFalse(csp.contains("unsafe-inline"), csp);

        var js = get("/ui.js", null);
        assertEquals(200, js.statusCode());
        assertTrue(js.headers().firstValue("Content-Type").orElseThrow().startsWith("text/javascript"));
        assertTrue(js.body().contains("/api/state"));

        var poly = get("/polymorph/polymorph.js", null);
        assertEquals(200, poly.statusCode());
        assertEquals("no-cache", poly.headers().firstValue("Cache-Control").orElseThrow());
        String etag = poly.headers().firstValue("ETag").orElseThrow();
        var again = http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + ui.port() + "/polymorph/polymorph.js"))
                .header("If-None-Match", etag).GET().build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(304, again.statusCode());

        var css = get("/polymorph/theme.css", null);
        assertEquals(200, css.statusCode());
        assertTrue(css.headers().firstValue("Content-Type").orElseThrow().startsWith("text/css"));

        // Every chunk polymorph.js imports is there, and cached for good (its name changes with its content).
        var m = java.util.regex.Pattern.compile("\\./chunks/([A-Za-z0-9_.-]+\\.js)").matcher(poly.body());
        assertTrue(m.find());
        var chunk = get("/polymorph/chunks/" + m.group(1), null);
        assertEquals(200, chunk.statusCode());
        assertTrue(chunk.headers().firstValue("Cache-Control").orElseThrow().contains("immutable"));

        for (String bad : new String[] {"/polymorph/LICENSE", "/polymorph/nope.js", "/polymorph/chunks/../polymorph.js",
                "/polymorph/%2e%2e/ui/ui.js", "/polymorph/sub/dir/x.js", "/index.html"}) {
            assertEquals(404, get(bad, null).statusCode(), bad);
        }
    }

    @Test
    void apiRequiresTheToken() throws Exception {
        assertEquals(401, get("/api/state", null).statusCode());
        assertEquals(401, get("/api/state", "wrong").statusCode());
        assertEquals(200, get("/api/state", ui.token()).statusCode());
    }

    @Test
    void rejectsForeignHostHeader() throws Exception {
        // DNS rebinding: evil.example resolves to 127.0.0.1, so the browser sends Host: evil.example:PORT.
        // HttpClient won't let us set Host, so speak raw HTTP.
        try (Socket s = new Socket("127.0.0.1", ui.port())) {
            s.getOutputStream().write(("GET /api/state HTTP/1.1\r\nHost: evil.example:" + ui.port()
                    + "\r\nX-Vpnit-Token: " + ui.token() + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            String status = new String(s.getInputStream().readNBytes(12), StandardCharsets.US_ASCII);
            assertEquals("HTTP/1.1 403", status);
        }
    }

    @Test
    void rejectsCrossOriginPost() throws Exception {
        var r = http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + ui.port() + "/api/connect"))
                .header("X-Vpnit-Token", ui.token())
                .header("Origin", "https://evil.example")
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("")).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(403, r.statusCode());
        assertEquals(0, connects.get());
    }

    @Test
    void setupFromInviteThenConnectAndDisconnect() throws Exception {
        assertTrue(get("/api/state", ui.token()).body().contains("\"configured\":false"));
        assertTrue(post("/api/connect", "").body().contains("set up the connection first"));

        byte[] clientPriv = Keys.generatePrivateKey();
        String invite = new Invite("203.0.113.7:51820", serverPub, "10.99.0.5/24", Cidr.parse("10.99.0.0/24"), clientPriv).encode();
        var r = post("/api/setup", "invite=" + enc(invite) + "&mode=full");
        assertEquals(200, r.statusCode(), r.body());
        assertTrue(r.body().contains("\"configured\":true"), r.body());
        assertTrue(r.body().contains("\"mode\":\"full\""), r.body());
        assertTrue(r.body().contains(Keys.encode(Keys.publicKey(clientPriv))), "public key shown");
        assertFalse(r.body().contains(Keys.encode(clientPriv)), "the private key never goes back to the browser");
        assertEquals("rw-------", java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(conf)));

        r = post("/api/connect", "");
        assertTrue(r.body().contains("\"connected\":true"), r.body());
        assertTrue(r.body().contains("\"handshakeSecondsAgo\":3"), r.body());
        assertEquals(1, connects.get());

        assertEquals(400, post("/api/setup", "invite=" + enc(invite)).statusCode(), "no setup changes while connected");

        r = post("/api/disconnect", "");
        assertTrue(r.body().contains("\"connected\":false"));
        assertEquals(1, closes.get());
    }

    @Test
    void manualSetupWithNewKeyTellsUserToSendPublicKey() throws Exception {
        var r = post("/api/setup", "endpoint=" + enc("203.0.113.7:51820") + "&server=" + enc(Keys.encode(serverPub))
                + "&address=" + enc("10.99.0.9/24") + "&mode=split");
        assertEquals(200, r.statusCode(), r.body());
        assertTrue(r.body().contains("send the admin your public key"), r.body());
        assertEquals("split", ClientSetup.mode(Config.load(conf)));
    }

    @Test
    void badInputGivesAReadableError() throws Exception {
        var r = post("/api/setup", "invite=" + enc("vpnit1:garbage!!"));
        assertEquals(400, r.statusCode());
        assertTrue(r.body().contains("damaged"), r.body());
        assertFalse(Files.exists(conf));
    }

    @Test
    void generateKeyCreatesKeyFile() throws Exception {
        var r = post("/api/key", "");
        assertEquals(200, r.statusCode());
        String pub = ClientSetup.ensureKey(conf);
        assertTrue(r.body().contains(pub));
        assertTrue(r.body().contains("--pubkey " + pub), r.body()); // ("<" is JSON-escaped as <)
    }

    @Test
    void jsonEscaping() {
        assertEquals("\"a\\\"b\\\\c\\n\\u003c/script>\"", UiServer.q("a\"b\\c\n</script>"));
    }
}
