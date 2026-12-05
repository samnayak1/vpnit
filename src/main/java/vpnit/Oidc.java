package vpnit;

import java.io.IOException;
import java.math.BigInteger;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.RSAPublicKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

/**
 * Minimal OpenID Connect client for one provider (AWS Cognito in practice): discovery, the authorization-code flow with
 * PKCE, and ID-token verification.
 *
 * <p>The ID token is only trusted after: RS256 signature checked against the provider's published keys (JWKS), issuer
 * equals the configured user pool, audience equals our client id, {@code token_use} is "id" (Cognito), not expired,
 * and the nonce matches the one this login started with (so a token can't be replayed into another session).
 */
final class Oidc {
    private static final Duration HTTP_TIMEOUT = Duration.ofSeconds(10);
    private static final long CLOCK_SKEW_SECONDS = 60;
    private static final SecureRandom RANDOM = new SecureRandom();

    record Provider(String authorizationEndpoint, String tokenEndpoint, String jwksUri, String logoutEndpoint) {}

    /** A signed-in user. {@code groups} are the Cognito groups at sign-in time. */
    record Identity(String subject, String email, List<String> groups) {}

    private final String issuer;
    private final String clientId;
    private final String clientSecret;
    private final HttpClient http;
    private final Supplier<Instant> now;
    private volatile Provider provider;
    private volatile Map<String, PublicKey> keys = Map.of();
    private volatile Instant keysFetched = Instant.EPOCH;

    Oidc(String issuer, String clientId, String clientSecret, HttpClient http, Supplier<Instant> now) {
        this.issuer = stripSlash(issuer);
        this.clientId = clientId;
        this.clientSecret = clientSecret;
        this.http = http;
        this.now = now;
        URI u = URI.create(this.issuer);
        boolean loopback = "127.0.0.1".equals(u.getHost()) || "localhost".equals(u.getHost());
        if (!"https".equals(u.getScheme()) && !loopback) throw new IllegalArgumentException("Issuer must be an https:// URL");
    }

    /** Fetches (once) the provider's endpoints from {@code <issuer>/.well-known/openid-configuration}. */
    Provider provider() throws IOException {
        Provider p = provider;
        if (p != null) return p;
        Map<String, Object> d = Json.object(get(issuer + "/.well-known/openid-configuration"));
        if (!issuer.equals(stripSlash(str(d, "issuer")))) throw new IOException("discovery document is for a different issuer");
        String authz = str(d, "authorization_endpoint");
        if (authz == null) {
            throw new IOException("the user pool has no sign-in domain yet: add a Cognito domain (see the guide)");
        }
        String logout = str(d, "end_session_endpoint");
        if (logout == null) {
            // Cognito publishes no end_session_endpoint; its logout page lives on the same domain as authorize.
            URI a = URI.create(authz);
            logout = a.getScheme() + "://" + a.getAuthority() + "/logout";
        }
        p = new Provider(authz, str(d, "token_endpoint"), str(d, "jwks_uri"), logout);
        provider = p;
        return p;
    }

    String authorizeUrl(String redirectUri, String state, String nonce, String codeVerifier) throws IOException {
        return provider().authorizationEndpoint() + "?response_type=code"
                + "&client_id=" + enc(clientId)
                + "&redirect_uri=" + enc(redirectUri)
                + "&scope=" + enc("openid email")
                + "&state=" + enc(state)
                + "&nonce=" + enc(nonce)
                + "&code_challenge=" + enc(pkceChallenge(codeVerifier))
                + "&code_challenge_method=S256";
    }

    String logoutUrl(String returnTo) throws IOException {
        return provider().logoutEndpoint() + "?client_id=" + enc(clientId) + "&logout_uri=" + enc(returnTo);
    }

    /** Exchanges the code from the callback for tokens and returns the verified identity. */
    Identity signIn(String code, String redirectUri, String codeVerifier, String expectedNonce) throws IOException {
        String form = "grant_type=authorization_code&code=" + enc(code) + "&redirect_uri=" + enc(redirectUri)
                + "&client_id=" + enc(clientId) + "&code_verifier=" + enc(codeVerifier);
        String basic = Base64.getEncoder().encodeToString((enc(clientId) + ":" + enc(clientSecret)).getBytes(StandardCharsets.UTF_8));
        HttpRequest req = HttpRequest.newBuilder(URI.create(provider().tokenEndpoint()))
                .timeout(HTTP_TIMEOUT)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("Authorization", "Basic " + basic)
                .POST(HttpRequest.BodyPublishers.ofString(form)).build();
        HttpResponse<String> res = send(req);
        if (res.statusCode() != 200) {
            throw new IOException("sign-in was refused by the identity provider (HTTP " + res.statusCode() + "): " + errorOf(res.body()));
        }
        String idToken = str(Json.object(res.body()), "id_token");
        if (idToken == null) throw new IOException("the identity provider returned no ID token");
        return verifyIdToken(idToken, expectedNonce);
    }

    Identity verifyIdToken(String jwt, String expectedNonce) throws IOException {
        String[] parts = jwt.split("\\.");
        if (parts.length != 3) throw new IOException("malformed ID token");
        Map<String, Object> header = Json.object(new String(b64(parts[0]), StandardCharsets.UTF_8));
        if (!"RS256".equals(header.get("alg"))) throw new IOException("unexpected token algorithm " + header.get("alg"));
        PublicKey key = key(str(header, "kid"));
        try {
            Signature sig = Signature.getInstance("SHA256withRSA");
            sig.initVerify(key);
            sig.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
            if (!sig.verify(b64(parts[2]))) throw new IOException("ID token signature is invalid");
        } catch (GeneralSecurityException e) {
            throw new IOException("ID token signature could not be checked: " + e.getMessage(), e);
        }

        Map<String, Object> c = Json.object(new String(b64(parts[1]), StandardCharsets.UTF_8));
        long t = now.get().getEpochSecond();
        if (!issuer.equals(stripSlash(str(c, "iss")))) throw new IOException("ID token is from a different issuer");
        Object aud = c.get("aud");
        boolean audOk = clientId.equals(aud) || (aud instanceof List<?> l && l.contains(clientId));
        if (!audOk) throw new IOException("ID token is for a different app client");
        if (c.containsKey("token_use") && !"id".equals(c.get("token_use"))) throw new IOException("not an ID token");
        if (!(c.get("exp") instanceof Long exp) || exp + CLOCK_SKEW_SECONDS < t) throw new IOException("ID token has expired");
        if (c.get("iat") instanceof Long iat && iat - CLOCK_SKEW_SECONDS > t) throw new IOException("ID token is from the future");
        if (expectedNonce != null && !expectedNonce.equals(c.get("nonce"))) throw new IOException("ID token nonce does not match");
        String sub = str(c, "sub");
        if (sub == null || sub.isBlank()) throw new IOException("ID token has no subject");

        List<String> groups = new ArrayList<>();
        if (c.get("cognito:groups") instanceof List<?> gl) {
            for (Object g : gl) if (g instanceof String gs) groups.add(gs);
        }
        return new Identity(sub, str(c, "email"), List.copyOf(groups));
    }

    /** The signing key with this id, refreshing the key set (at most once a minute) when the id is unknown. */
    private PublicKey key(String kid) throws IOException {
        PublicKey k = keys.get(kid);
        if (k != null) return k;
        synchronized (this) {
            k = keys.get(kid);
            if (k == null && Duration.between(keysFetched, now.get()).getSeconds() >= 60) {
                keys = fetchKeys();
                keysFetched = now.get();
                k = keys.get(kid);
            }
        }
        if (k == null) throw new IOException("ID token is signed with an unknown key");
        return k;
    }

    Map<String, PublicKey> fetchKeys() throws IOException {
        Map<String, Object> jwks = Json.object(get(provider().jwksUri()));
        Map<String, PublicKey> out = new HashMap<>();
        if (jwks.get("keys") instanceof List<?> list) {
            for (Object o : list) {
                if (!(o instanceof Map<?, ?> m) || !"RSA".equals(m.get("kty"))) continue;
                if (m.get("use") != null && !"sig".equals(m.get("use"))) continue;
                try {
                    BigInteger n = new BigInteger(1, b64((String) m.get("n")));
                    BigInteger e = new BigInteger(1, b64((String) m.get("e")));
                    out.put((String) m.get("kid"), KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(n, e)));
                } catch (GeneralSecurityException | RuntimeException ex) {
                    Log.warn("ignoring unusable key %s in the provider's key set: %s", m.get("kid"), ex.getMessage());
                }
            }
        }
        return Map.copyOf(out);
    }

    // =====================================================================================================
    // Helpers
    // =====================================================================================================

    static String random(int bytes) {
        byte[] b = new byte[bytes];
        RANDOM.nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    static String pkceChallenge(String verifier) {
        try {
            byte[] h = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(h);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private String get(String url) throws IOException {
        HttpResponse<String> res = send(HttpRequest.newBuilder(URI.create(url)).timeout(HTTP_TIMEOUT).GET().build());
        if (res.statusCode() != 200) throw new IOException("GET " + url + " returned HTTP " + res.statusCode());
        return res.body();
    }

    private HttpResponse<String> send(HttpRequest req) throws IOException {
        try {
            return http.send(req, HttpResponse.BodyHandlers.ofString());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted", e);
        }
    }

    private static String errorOf(String body) {
        try {
            Map<String, Object> m = Json.object(body);
            return String.valueOf(m.getOrDefault("error_description", m.getOrDefault("error", "unknown error")));
        } catch (RuntimeException e) {
            return "unknown error";
        }
    }

    private static byte[] b64(String s) throws IOException {
        try {
            return Base64.getUrlDecoder().decode(s);
        } catch (IllegalArgumentException e) {
            throw new IOException("malformed token (bad base64)");
        }
    }

    private static String str(Map<?, ?> m, String k) {
        return m.get(k) instanceof String s ? s : null;
    }

    private static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }

    private static String stripSlash(String s) {
        return s != null && s.endsWith("/") ? s.substring(0, s.length() - 1) : s;
    }
}
