package vpnit;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

/**
 * A stand-in for a Cognito user pool on 127.0.0.1: discovery, JWKS and a token endpoint that checks the client secret
 * and PKCE, and returns an RS256-signed ID token carrying the nonce the login started with.
 */
final class FakeIdp implements AutoCloseable {
    static final String CLIENT_ID = "test-client";
    static final String CLIENT_SECRET = "test-secret";
    static final String KID = "key-1";

    final KeyPair keys;
    final HttpServer http;
    final String issuer;
    private final Map<String, Grant> grants = new ConcurrentHashMap<>();
    volatile int tokenRequests;

    private record Grant(String challenge, String nonce, String redirectUri, String claims) {}

    FakeIdp() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        keys = g.generateKeyPair();
        http = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 16);
        issuer = "http://127.0.0.1:" + http.getAddress().getPort() + "/pool";
        http.createContext("/", this::handle);
        http.start();
    }

    /** Runs the fake user pool until killed, printing its issuer URL; used to test the native binary's `vpnit web`. */
    public static void main(String[] args) throws Exception {
        FakeIdp idp = new FakeIdp();
        System.out.println(idp.issuer);
        System.out.flush();
        Thread.sleep(Long.MAX_VALUE);
    }

    @Override
    public void close() {
        http.stop(0);
    }

    String base() {
        return "http://127.0.0.1:" + http.getAddress().getPort();
    }

    /**
     * What Cognito does when the user signs in on its page: remembers the PKCE challenge and nonce from the authorize URL
     * and returns the code it would put in the redirect.
     */
    String approve(String authorizeUrl, String sub, String email, List<String> groups) {
        Map<String, String> q = query(URI.create(authorizeUrl).getRawQuery());
        if (!CLIENT_ID.equals(q.get("client_id")) || !"S256".equals(q.get("code_challenge_method"))) {
            throw new IllegalArgumentException("bad authorize request " + authorizeUrl);
        }
        long now = System.currentTimeMillis() / 1000;
        String claims = "{\"iss\":\"%s\",\"aud\":\"%s\",\"sub\":\"%s\",\"email\":\"%s\",\"token_use\":\"id\",\"iat\":%d,\"exp\":%d,\"nonce\":\"%s\",\"cognito:groups\":[%s]}"
                .formatted(issuer, CLIENT_ID, sub, email, now, now + 3600, q.get("nonce"),
                        groups.stream().map(x -> "\"" + x + "\"").collect(Collectors.joining(",")));
        String code = Oidc.random(16);
        grants.put(code, new Grant(q.get("code_challenge"), q.get("nonce"), q.get("redirect_uri"), claims));
        return code;
    }

    String sign(String claimsJson) throws Exception {
        return sign("{\"alg\":\"RS256\",\"kid\":\"" + KID + "\"}", claimsJson);
    }

    String sign(String headerJson, String claimsJson) throws Exception {
        String input = b64(headerJson.getBytes(StandardCharsets.UTF_8)) + "." + b64(claimsJson.getBytes(StandardCharsets.UTF_8));
        Signature s = Signature.getInstance("SHA256withRSA");
        s.initSign(keys.getPrivate());
        s.update(input.getBytes(StandardCharsets.US_ASCII));
        return input + "." + b64(s.sign());
    }

    private void handle(HttpExchange ex) throws IOException {
        try (ex) {
            String path = ex.getRequestURI().getPath();
            switch (path) {
                case "/pool/.well-known/openid-configuration" -> send(ex, 200, """
                        {"issuer":"%s","authorization_endpoint":"%s/oauth2/authorize","token_endpoint":"%s/oauth2/token",
                         "jwks_uri":"%s/pool/jwks","response_types_supported":["code"]}""".formatted(issuer, base(), base(), base()));
                case "/pool/jwks" -> {
                    RSAPublicKey k = (RSAPublicKey) keys.getPublic();
                    send(ex, 200, "{\"keys\":[{\"kty\":\"RSA\",\"use\":\"sig\",\"alg\":\"RS256\",\"kid\":\"%s\",\"n\":\"%s\",\"e\":\"%s\"}]}"
                            .formatted(KID, b64(unsigned(k.getModulus())), b64(unsigned(k.getPublicExponent()))));
                }
                case "/oauth2/token" -> token(ex);
                case "/test/approve" -> { // for manual and scripted runs (see main): ?url=<authorize url>&sub=&email=&groups=a,b
                    Map<String, String> q = query(ex.getRequestURI().getRawQuery());
                    String g = q.getOrDefault("groups", "");
                    send(ex, 200, approve(q.get("url"), q.get("sub"), q.get("email"), g.isEmpty() ? List.of() : List.of(g.split(","))));
                }
                default -> send(ex, 404, "{}");
            }
        } catch (Exception e) {
            send(ex, 500, "{\"error\":\"" + e + "\"}");
        }
    }

    private void token(HttpExchange ex) throws Exception {
        tokenRequests++;
        String basic = "Basic " + Base64.getEncoder().encodeToString((CLIENT_ID + ":" + CLIENT_SECRET).getBytes(StandardCharsets.UTF_8));
        if (!basic.equals(ex.getRequestHeaders().getFirst("Authorization"))) {
            send(ex, 401, "{\"error\":\"invalid_client\"}");
            return;
        }
        Map<String, String> f = query(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.US_ASCII));
        Grant g = grants.remove(f.getOrDefault("code", ""));
        if (g == null || !g.redirectUri().equals(f.get("redirect_uri"))) {
            send(ex, 400, "{\"error\":\"invalid_grant\"}");
            return;
        }
        if (!g.challenge().equals(Oidc.pkceChallenge(f.getOrDefault("code_verifier", "")))) {
            send(ex, 400, "{\"error\":\"invalid_grant\",\"error_description\":\"PKCE verification failed\"}");
            return;
        }
        send(ex, 200, "{\"id_token\":\"" + sign(g.claims()) + "\",\"token_type\":\"Bearer\"}");
    }

    static Map<String, String> query(String raw) {
        try {
            return raw == null ? Map.of() : UiServer.parseForm(new ByteArrayInputStream(raw.getBytes(StandardCharsets.US_ASCII)));
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static void send(HttpExchange ex, int code, String body) throws IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json");
        ex.sendResponseHeaders(code, b.length);
        ex.getResponseBody().write(b);
    }

    static String b64(byte[] b) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    private static byte[] unsigned(BigInteger i) {
        byte[] b = i.toByteArray();
        return b[0] == 0 ? java.util.Arrays.copyOfRange(b, 1, b.length) : b;
    }
}
