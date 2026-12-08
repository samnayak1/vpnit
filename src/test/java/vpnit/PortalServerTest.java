package vpnit;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import vpnit.crypto.Keys;

import java.net.Socket;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** The admin portal's API and access checks, against a real config + SQLite database, without a running VPN. */
class PortalServerTest {
    @TempDir
    Path dir;
    Path conf;
    PortalServer portal;
    final HttpClient http = HttpClient.newHttpClient();

    @BeforeEach
    void setUp() throws Exception {
        conf = dir.resolve("server.conf");
        Files.writeString(conf, """
                [Interface]
                PrivateKey = %s
                Address = 10.99.0.1/24
                ListenPort = 51820
                Name = vpnit-test0
                PublicEndpoint = 203.0.113.7:51820
                Database = peers.db
                """.formatted(Keys.encode(Keys.generatePrivateKey())));
        portal = PortalServer.start(conf, "127.0.0.1:0", List.of());
    }

    @AfterEach
    void tearDown() {
        if (portal != null) portal.close();
    }

    String base() {
        return "http://127.0.0.1:" + portal.port();
    }

    HttpResponse<String> get(String token) throws Exception {
        var b = HttpRequest.newBuilder(URI.create(base() + "/api/clients")).GET();
        if (token != null) b.header("X-Vpnit-Token", token);
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    HttpResponse<String> add(String name, String publicKey) throws Exception {
        String form = "name=" + URLEncoder.encode(name, StandardCharsets.UTF_8)
                + (publicKey == null ? "" : "&publicKey=" + URLEncoder.encode(publicKey, StandardCharsets.UTF_8));
        return http.send(HttpRequest.newBuilder(URI.create(base() + "/api/clients"))
                .header("X-Vpnit-Token", portal.token())
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form)).build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void pageLoadsAndApiNeedsToken() throws Exception {
        var page = http.send(HttpRequest.newBuilder(URI.create(base() + "/")).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(200, page.statusCode());
        assertTrue(page.body().contains("<title>vpnit portal</title>"));
        assertEquals("DENY", page.headers().firstValue("X-Frame-Options").orElseThrow());
        assertFalse(page.headers().firstValue("Content-Security-Policy").orElseThrow().contains("unsafe-inline"));
        for (String asset : new String[] {"/portal.js", "/polymorph/polymorph.js", "/polymorph/theme.css"}) {
            var a = http.send(HttpRequest.newBuilder(URI.create(base() + asset)).build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, a.statusCode(), asset);
        }
        assertEquals(401, get(null).statusCode());
        assertEquals(401, get("nope").statusCode());
        var r = get(portal.token());
        assertEquals(200, r.statusCode());
        assertTrue(r.body().contains("\"clients\":[]"), r.body());
        assertTrue(r.body().contains("\"serverRunning\":false"), "no daemon in this test: " + r.body());
    }

    @Test
    void addsClientsWithInvitesAndListsThem() throws Exception {
        var r = add("laptop", null);
        assertEquals(200, r.statusCode(), r.body());
        assertTrue(r.body().contains("\"address\":\"10.99.0.2\""), r.body());
        assertTrue(r.body().contains("\"secret\":true"), "server-generated key: the invite is a secret");
        String invite = r.body().replaceAll(".*\"invite\":\"([^\"]+)\".*", "$1");
        Invite inv = Invite.decode(invite);
        assertEquals("203.0.113.7:51820", inv.endpoint());
        assertEquals("10.99.0.2/24", inv.address());
        assertTrue(inv.hasPrivateKey());

        String phoneKey = Keys.encode(Keys.publicKey(Keys.generatePrivateKey()));
        r = add("phone", phoneKey);
        assertEquals(200, r.statusCode(), r.body());
        assertTrue(r.body().contains("\"secret\":false"), "own key: nothing secret in the invite");
        assertFalse(Invite.decode(r.body().replaceAll(".*\"invite\":\"([^\"]+)\".*", "$1")).hasPrivateKey());

        String list = get(portal.token()).body();
        assertTrue(list.contains("\"name\":\"laptop\"") && list.contains("\"name\":\"phone\""), list);
        assertTrue(list.contains("\"address\":\"10.99.0.3\""), list);
        assertTrue(list.contains("\"addedAt\":\"20"), "added date from the database: " + list);
        assertTrue(list.contains(phoneKey), list);
        assertFalse(list.contains(inv.toString()), "never lists private keys");

        // The CLI sees the same clients: one store.
        assertEquals(2, ServerAdmin.list(conf).clients().size());
    }

    @Test
    void rejectsBadInput() throws Exception {
        assertEquals(200, add("laptop", null).statusCode());
        var dup = add("laptop", null);
        assertEquals(400, dup.statusCode());
        assertTrue(dup.body().contains("already exists"), dup.body());
        var bad = add("no spaces please", null);
        assertEquals(400, bad.statusCode());
        assertTrue(bad.body().contains("letters, digits"), bad.body());
        assertEquals(400, add("x", "not-a-key").statusCode());
    }

    @Test
    void rejectsForeignHostAndCrossOriginPosts() throws Exception {
        try (Socket s = new Socket("127.0.0.1", portal.port())) {
            s.getOutputStream().write(("GET /api/clients HTTP/1.1\r\nHost: evil.example:" + portal.port()
                    + "\r\nX-Vpnit-Token: " + portal.token() + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            assertEquals("HTTP/1.1 403", new String(s.getInputStream().readNBytes(12), StandardCharsets.US_ASCII));
        }
        var r = http.send(HttpRequest.newBuilder(URI.create(base() + "/api/clients"))
                .header("X-Vpnit-Token", portal.token()).header("Origin", "https://evil.example")
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("name=sneaky")).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(403, r.statusCode());
        assertTrue(ServerAdmin.list(conf).clients().isEmpty());
    }

    @Test
    void allowListRestrictsByVpnAddress() throws Exception {
        add("laptop", null); // 10.99.0.2
        portal.close();
        portal = PortalServer.start(conf, "127.0.0.1:0", List.of("laptop"));
        // This test connects from 127.0.0.1, which isn't laptop's VPN address.
        assertEquals(403, get(portal.token()).statusCode());
        assertThrows(IllegalArgumentException.class, () -> PortalServer.start(conf, "127.0.0.1:0", List.of("ghost")));
    }

    @Test
    void ipv6ListenAddressAcceptsTheShortForm() throws Exception {
        portal.close();
        portal = PortalServer.start(conf, "[::1]:0", List.of());
        assertTrue(portal.url().startsWith("http://[::1]:"), portal.url());
        var r = http.send(HttpRequest.newBuilder(URI.create("http://[::1]:" + portal.port() + "/api/clients"))
                .header("X-Vpnit-Token", portal.token()).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(200, r.statusCode(), "Host: [::1]:port must be accepted");
    }

    @Test
    void explainsWhenTheVpnAddressIsNotUp() {
        portal.close();
        portal = null;
        // Default listen address is the server's VPN address, which doesn't exist on this machine.
        var e = assertThrows(IllegalArgumentException.class, () -> PortalServer.start(conf, null, List.of()));
        assertTrue(e.getMessage().contains("start the VPN first"), e.getMessage());
    }
}
