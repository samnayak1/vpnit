package vpnit;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.InputStream;
import java.net.BindException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;

import static vpnit.UiServer.q;

/**
 * `vpnit portal`: the admin web page on the server, for listing clients and adding new ones.
 *
 * <p>By default it listens on the server's VPN address (e.g. 10.99.0.1:8080), so only connected VPN clients can reach
 * it. The tunnel already encrypts that traffic, so plain HTTP needs no certificate or domain. Every VPN client can
 * reach that address, though, and this page creates new VPN users, so:
 * <ul>
 *   <li>every API call needs the random token printed in the link at startup ({@code X-Vpnit-Token} header);</li>
 *   <li>{@code --allow laptop,desktop} additionally accepts only those clients. Their source addresses can be
 *       trusted: the VPN server drops any packet whose inner source isn't in the sending peer's AllowedIPs;</li>
 *   <li>the Host header must name this server (against DNS rebinding), Origin must match on POSTs, and the page
 *       can't be framed.</li>
 * </ul>
 */
final class PortalServer implements AutoCloseable {
    private static final int DEFAULT_PORT = 8080;

    private final Path configFile;
    private final HttpServer http;
    private final Set<String> hosts;          // acceptable Host header values
    private final Set<String> allowedSources; // empty = any VPN client (token still required)
    private final String token;
    private final String url;
    private final CountDownLatch stopped = new CountDownLatch(1);

    private PortalServer(Path configFile, HttpServer http, Set<String> hosts, Set<String> allowedSources, String token, String url) {
        this.configFile = configFile;
        this.http = http;
        this.hosts = hosts;
        this.allowedSources = allowedSources;
        this.token = token;
        this.url = url;
    }

    /**
     * @param listen    "host:port", or null for the server's VPN address and port 8080
     * @param allowNames client names that may use the portal, or empty for any VPN client with the token
     */
    static PortalServer start(Path configFile, String listen, List<String> allowNames) throws IOException {
        Config cfg = PeerStore.effective(configFile, Config.load(configFile));
        InetSocketAddress addr;
        String literal; // the host as the user will type it in the browser, e.g. 10.99.0.1 or [::1]
        if (listen == null) {
            literal = PeerAdmin.format(addressOf(PeerAdmin.serverAddress(cfg)));
            addr = new InetSocketAddress(InetAddress.ofLiteral(literal), DEFAULT_PORT);
        } else {
            int i = listen.lastIndexOf(':');
            if (i <= 0) throw new IllegalArgumentException("--listen expects HOST:PORT, e.g. 10.99.0.1:8080");
            String host = listen.substring(0, i).replace("[", "").replace("]", "");
            literal = host.contains(":") ? "[" + host + "]" : host;
            int port;
            try {
                port = Integer.parseInt(listen.substring(i + 1));
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("--listen: bad port in " + listen);
            }
            if (port < 0 || port > 65535) throw new IllegalArgumentException("--listen: port out of range in " + listen);
            try {
                addr = new InetSocketAddress(InetAddress.ofLiteral(host), port); // an IP, never a DNS lookup
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("--listen needs an IP address, got " + host);
            }
        }

        Set<String> allowed = new HashSet<>();
        for (String name : allowNames) {
            Config.PeerConfig p = PeerAdmin.findPeer(cfg, name);
            if (p == null) throw new IllegalArgumentException("--allow: no client named " + name);
            p.allowedIps().stream().filter(c -> c.prefix() == (c.isIpv6() ? 128 : 32))
                    .forEach(c -> allowed.add(c.toString().substring(0, c.toString().indexOf('/'))));
        }

        HttpServer http;
        try {
            http = HttpServer.create(addr, 16);
        } catch (BindException e) {
            throw new IllegalArgumentException("cannot listen on " + addr.getAddress().getHostAddress() + ":" + addr.getPort()
                    + " (" + e.getMessage() + "). If that's the VPN address, start the VPN first so the interface exists; "
                    + "or use --listen 127.0.0.1:" + DEFAULT_PORT + " and an SSH tunnel.");
        }
        int port = http.getAddress().getPort();
        // Java prints IPv6 in long form (0:0:0:0:0:0:0:1), browsers send what was typed ([::1]): accept both.
        String javaForm = addr.getAddress() instanceof Inet6Address ? "[" + addr.getAddress().getHostAddress() + "]"
                : addr.getAddress().getHostAddress();
        Set<String> hosts = new HashSet<>(List.of(literal + ":" + port, javaForm + ":" + port)); // same for IPv4
        if (addr.getAddress().isLoopbackAddress()) hosts.add("localhost:" + port);

        byte[] t = new byte[16];
        new SecureRandom().nextBytes(t);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(t);
        PortalServer s = new PortalServer(configFile, http, hosts, Set.copyOf(allowed), token,
                "http://" + literal + ":" + port + "/#t=" + token);
        http.createContext("/", s::handle);
        http.setExecutor(Executors.newFixedThreadPool(2, r -> Thread.ofPlatform().name("portal-http").daemon(true).unstarted(r)));
        http.start();
        return s;
    }

    private static byte[] addressOf(vpnit.proto.Cidr c) {
        String s = c.toString();
        return InetAddress.ofLiteral(s.substring(0, s.indexOf('/'))).getAddress();
    }

    String url() {
        return url;
    }

    String token() {
        return token;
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
    // Requests
    // =====================================================================================================

    private void handle(HttpExchange ex) throws IOException {
        try (ex) {
            Headers rh = ex.getResponseHeaders();
            rh.set("X-Frame-Options", "DENY");
            rh.set("X-Content-Type-Options", "nosniff");
            rh.set("Referrer-Policy", "no-referrer");
            rh.set("Cache-Control", "no-store");

            if (!hosts.contains(ex.getRequestHeaders().getFirst("Host"))) {
                UiServer.send(ex, 403, "text/plain", "forbidden: unexpected Host header");
                return;
            }
            String source = ex.getRemoteAddress().getAddress().getHostAddress();
            if (!allowedSources.isEmpty() && !allowedSources.contains(source)) {
                UiServer.send(ex, 403, "text/plain", "forbidden: this VPN client may not use the portal");
                return;
            }
            String path = ex.getRequestURI().getPath();
            String method = ex.getRequestMethod();
            if (path.equals("/") && method.equals("GET")) {
                rh.set("Content-Security-Policy", UiServer.CSP);
                UiServer.send(ex, 200, "text/html; charset=utf-8", page());
                return;
            }
            if (path.equals("/portal.js")) {
                Assets.serve(ex, "/vpnit/portal/portal.js", false);
                return;
            }
            if (Assets.servePolymorph(ex, path)) return;
            if (!path.equals("/api/clients")) {
                UiServer.send(ex, 404, "text/plain", "not found");
                return;
            }
            String presented = ex.getRequestHeaders().getFirst("X-Vpnit-Token");
            if (presented == null || !MessageDigest.isEqual(presented.getBytes(StandardCharsets.UTF_8), token.getBytes(StandardCharsets.UTF_8))) {
                UiServer.sendJson(ex, 401, "{\"error\":" + q("missing or wrong access token: open the link printed by `vpnit portal`") + "}");
                return;
            }
            try {
                switch (method) {
                    case "GET" -> UiServer.sendJson(ex, 200, listJson());
                    case "POST" -> {
                        String origin = ex.getRequestHeaders().getFirst("Origin");
                        if (origin != null && !(origin.startsWith("http://") && hosts.contains(origin.substring(7)))) {
                            UiServer.sendJson(ex, 403, "{\"error\":\"cross-origin request refused\"}");
                            return;
                        }
                        String ct = ex.getRequestHeaders().getFirst("Content-Type");
                        if (ct == null || !ct.startsWith("application/x-www-form-urlencoded")) {
                            UiServer.sendJson(ex, 415, "{\"error\":\"expected a form-encoded body\"}");
                            return;
                        }
                        Map<String, String> f = UiServer.parseForm(ex.getRequestBody());
                        UiServer.sendJson(ex, 200, addJson(f.get("name"), f.get("publicKey")));
                    }
                    default -> UiServer.sendJson(ex, 405, "{\"error\":\"method not allowed\"}");
                }
            } catch (IllegalArgumentException | IllegalStateException e) {
                UiServer.sendJson(ex, 400, "{\"error\":" + q(String.valueOf(e.getMessage())) + "}");
            } catch (IOException | RuntimeException e) {
                Log.warn("portal: %s", e);
                UiServer.sendJson(ex, 500, "{\"error\":" + q(String.valueOf(e.getMessage())) + "}");
            }
        }
    }

    private String listJson() throws IOException {
        ServerAdmin.Listing l = ServerAdmin.list(configFile);
        StringBuilder j = new StringBuilder("{\"serverRunning\":").append(l.serverRunning())
                .append(",\"store\":").append(q(l.store())).append(",\"clients\":[");
        boolean first = true;
        for (ServerAdmin.Client c : l.clients()) {
            if (!first) j.append(',');
            first = false;
            j.append("{\"name\":").append(q(c.name()))
                    .append(",\"publicKey\":").append(q(c.publicKey()))
                    .append(",\"address\":").append(q(c.address()))
                    .append(",\"endpoint\":").append(c.endpoint() == null ? "null" : q(c.endpoint()))
                    .append(",\"handshakeSecondsAgo\":").append(c.handshakeSecondsAgo())
                    .append(",\"rxBytes\":").append(c.rxBytes())
                    .append(",\"txBytes\":").append(c.txBytes())
                    .append(",\"addedAt\":").append(c.addedAt() == null ? "null" : q(c.addedAt()))
                    .append(",\"ownerEmail\":").append(c.ownerEmail() == null ? "null" : q(c.ownerEmail()))
                    .append('}');
        }
        return j.append("]}").toString();
    }

    private String addJson(String name, String publicKey) throws IOException {
        ServerAdmin.Added a = ServerAdmin.add(configFile, name == null ? null : name.strip(), publicKey == null ? null : publicKey.strip(), null);
        Log.info("portal: added client %s (%s)", a.name(), a.address());
        return "{\"name\":" + q(a.name()) + ",\"address\":" + q(a.address()) + ",\"invite\":" + q(a.invite().encode())
                + ",\"secret\":" + a.secretInvite() + ",\"applied\":" + a.applied() + ",\"status\":" + q(a.status()) + "}";
    }

    private static byte[] pageBytes;

    private static synchronized byte[] page() throws IOException {
        if (pageBytes == null) {
            try (InputStream in = PortalServer.class.getResourceAsStream("/vpnit/portal/index.html")) {
                if (in == null) throw new IOException("portal page missing from the build");
                pageBytes = in.readAllBytes();
            }
        }
        return pageBytes;
    }
}
