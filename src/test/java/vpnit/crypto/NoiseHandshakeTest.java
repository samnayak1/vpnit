package vpnit.crypto;

import org.junit.jupiter.api.Test;

import java.security.GeneralSecurityException;

import static org.junit.jupiter.api.Assertions.*;

class NoiseHandshakeTest {
    final byte[] alicePriv = Keys.generatePrivateKey();
    final byte[] bobPriv = Keys.generatePrivateKey();
    final byte[] alicePub = Keys.publicKey(alicePriv);
    final byte[] bobPub = Keys.publicKey(bobPriv);

    @Test
    void keysRoundTripThroughBase64() {
        assertArrayEquals(alicePriv, Keys.decode(Keys.encode(alicePriv)));
        assertArrayEquals(alicePub, Keys.publicKey(alicePriv), "public key derivation is deterministic");
        assertThrows(IllegalArgumentException.class, () -> Keys.decode("dG9vc2hvcnQ="));
        assertThrows(IllegalArgumentException.class, () -> Keys.decode("not base64!!"));
    }

    @Test
    void handshakeProducesMatchingTransportKeys() throws Exception {
        byte[] m1 = new byte[NoiseHandshake.INIT_LEN];
        byte[] m2 = new byte[NoiseHandshake.RESPONSE_LEN];
        try (var alice = new NoiseHandshake.Initiator(alicePriv, bobPub)) {
            alice.writeInit(42L, m1, 0);
            try (var bob = NoiseHandshake.Responder.readInit(bobPriv, m1, 0, m1.length)) {
                assertArrayEquals(alicePub, bob.remoteStatic(), "responder learns who the initiator is");
                assertEquals(42L, bob.timestamp());
                var bobT = bob.writeResponse(m2, 0);
                var aliceT = alice.readResponse(m2, 0, m2.length);

                assertCanTalk(aliceT, bobT);
                assertCanTalk(bobT, aliceT);
            }
        }
    }

    @Test
    void initToWrongResponderFails() {
        byte[] evePriv = Keys.generatePrivateKey();
        byte[] m1 = new byte[NoiseHandshake.INIT_LEN];
        try (var alice = new NoiseHandshake.Initiator(alicePriv, bobPub)) {
            alice.writeInit(1L, m1, 0);
        }
        assertThrows(GeneralSecurityException.class,
                () -> NoiseHandshake.Responder.readInit(evePriv, m1, 0, m1.length),
                "only the holder of Bob's private key can read an init addressed to Bob");
    }

    @Test
    void tamperedInitFails() {
        byte[] m1 = new byte[NoiseHandshake.INIT_LEN];
        try (var alice = new NoiseHandshake.Initiator(alicePriv, bobPub)) {
            alice.writeInit(1L, m1, 0);
        }
        m1[50] ^= 1;
        assertThrows(GeneralSecurityException.class, () -> NoiseHandshake.Responder.readInit(bobPriv, m1, 0, m1.length));
    }

    @Test
    void tamperedResponseFails() throws Exception {
        byte[] m1 = new byte[NoiseHandshake.INIT_LEN];
        byte[] m2 = new byte[NoiseHandshake.RESPONSE_LEN];
        try (var alice = new NoiseHandshake.Initiator(alicePriv, bobPub)) {
            alice.writeInit(1L, m1, 0);
            try (var bob = NoiseHandshake.Responder.readInit(bobPriv, m1, 0, m1.length)) {
                bob.writeResponse(m2, 0);
            }
            m2[40] ^= 1;
            assertThrows(GeneralSecurityException.class, () -> alice.readResponse(m2, 0, m2.length));
        }
    }

    private static void assertCanTalk(NoiseHandshake.Transport from, NoiseHandshake.Transport to) throws Exception {
        byte[] plain = "hello through the tunnel".getBytes();
        byte[] ct = new byte[plain.length + 16];
        byte[] back = new byte[plain.length];
        from.send().setNonce(7);
        from.send().encryptWithAd(null, plain, 0, ct, 0, plain.length);
        to.receive().setNonce(7);
        int n = to.receive().decryptWithAd(null, ct, 0, back, 0, ct.length);
        assertEquals(plain.length, n);
        assertArrayEquals(plain, back);
    }
}
