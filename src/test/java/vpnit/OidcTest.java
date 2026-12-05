package vpnit;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** ID-token verification against a fake user pool with a real RSA key. */
class OidcTest {
    FakeIdp idp;
    Oidc oidc;
    long now = System.currentTimeMillis() / 1000;

    @BeforeEach
    void setUp() throws Exception {
        idp = new FakeIdp();
        oidc = new Oidc(idp.issuer, FakeIdp.CLIENT_ID, FakeIdp.CLIENT_SECRET, HttpClient.newHttpClient(), Instant::now);
    }

    @AfterEach
    void tearDown() {
        idp.close();
    }

    String claims(String extra) {
        return "{\"iss\":\"%s\",\"aud\":\"%s\",\"sub\":\"s-1\",\"email\":\"a@example.com\",\"token_use\":\"id\",\"iat\":%d,\"exp\":%d,\"nonce\":\"n1\"%s}"
                .formatted(idp.issuer, FakeIdp.CLIENT_ID, now, now + 3600, extra);
    }

    @Test
    void discovery() throws Exception {
        Oidc.Provider p = oidc.provider();
        assertEquals(idp.base() + "/oauth2/authorize", p.authorizationEndpoint());
        assertEquals(idp.base() + "/logout", p.logoutEndpoint(), "Cognito-style logout on the sign-in domain");
        assertEquals(1, oidc.fetchKeys().size());
        assertThrows(IllegalArgumentException.class,
                () -> new Oidc("http://example.com/pool", "c", "s", HttpClient.newHttpClient(), Instant::now), "https only");
    }

    @Test
    void acceptsAValidToken() throws Exception {
        Oidc.Identity id = oidc.verifyIdToken(idp.sign(claims(",\"cognito:groups\":[\"vpn-users\",\"x\"]")), "n1");
        assertEquals("s-1", id.subject());
        assertEquals("a@example.com", id.email());
        assertEquals(List.of("vpn-users", "x"), id.groups());
        assertEquals(List.of(), oidc.verifyIdToken(idp.sign(claims("")), "n1").groups());
    }

    @Test
    void rejectsBadTokens() throws Exception {
        String good = idp.sign(claims(""));
        String[] p = good.split("\\.");
        Map<String, String> bad = Map.of(
                "wrong nonce", good,
                "tampered claims", p[0] + "." + FakeIdp.b64(claims(",\"cognito:groups\":[\"vpn-users\"]").getBytes()) + "." + p[2],
                "alg none", idp.sign("{\"alg\":\"none\",\"kid\":\"key-1\"}", claims("")),
                "HS256", idp.sign("{\"alg\":\"HS256\",\"kid\":\"key-1\"}", claims("")),
                "unknown key", idp.sign("{\"alg\":\"RS256\",\"kid\":\"other\"}", claims("")),
                "expired", idp.sign(claims("").replace("\"exp\":" + (now + 3600), "\"exp\":" + (now - 120))),
                "other audience", idp.sign(claims("").replace(FakeIdp.CLIENT_ID, "someone-else")),
                "other issuer", idp.sign(claims("").replace(idp.issuer, "https://evil.example")),
                "access token", idp.sign(claims("").replace("\"token_use\":\"id\"", "\"token_use\":\"access\"")),
                "garbage", "a.b");
        for (var e : bad.entrySet()) {
            String nonce = e.getKey().equals("wrong nonce") ? "n2" : "n1";
            assertThrows(IOException.class, () -> oidc.verifyIdToken(e.getValue(), nonce), e.getKey());
        }
    }

    @Test
    void rejectsATokenSignedByAnotherKey() throws Exception {
        var other = KeyPairGenerator.getInstance("RSA");
        other.initialize(2048);
        var sig = java.security.Signature.getInstance("SHA256withRSA");
        sig.initSign(other.generateKeyPair().getPrivate());
        String input = FakeIdp.b64("{\"alg\":\"RS256\",\"kid\":\"key-1\"}".getBytes()) + "." + FakeIdp.b64(claims("").getBytes());
        sig.update(input.getBytes());
        assertThrows(IOException.class, () -> oidc.verifyIdToken(input + "." + FakeIdp.b64(sig.sign()), "n1"));
    }

    @Test
    void codeExchangeNeedsTheRightVerifier() throws Exception {
        String verifier = Oidc.random(32);
        String redirect = "https://join.example/callback";
        String url = oidc.authorizeUrl(redirect, "st", "n9", verifier);
        assertTrue(URI.create(url).getRawQuery().contains("code_challenge_method=S256"));

        String code = idp.approve(url, "s-2", "b@example.com", List.of("vpn-users"));
        assertThrows(IOException.class, () -> oidc.signIn(code, redirect, Oidc.random(32), "n9"), "wrong PKCE verifier");

        String code2 = idp.approve(url, "s-2", "b@example.com", List.of("vpn-users"));
        Oidc.Identity id = oidc.signIn(code2, redirect, verifier, "n9");
        assertEquals("s-2", id.subject());
        assertThrows(IOException.class, () -> oidc.signIn(code2, redirect, verifier, "n9"), "codes are single-use");
    }

    @Test
    void pkceChallengeIsBase64UrlSha256() {
        // value computed independently: base64url(sha256(verifier)) without padding
        assertEquals("EY7Nvt852eqcjNdYnsXnEI7QV7rHV2RWusj7wAfD0gw", Oidc.pkceChallenge("dBjftJeZ4CVP-mJ92K4EvTbGWnHUqi4iPskN3ocJ5Uk"));
    }
}
