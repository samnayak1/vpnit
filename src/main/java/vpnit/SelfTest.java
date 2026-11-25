package vpnit;

import vpnit.crypto.Keys;
import vpnit.crypto.NoiseHandshake;
import vpnit.proto.Messages;
import vpnit.proto.Session;

import java.util.Arrays;

/**
 * {@code vpnit selftest}: exercises key generation, the Noise handshake, encryption, and the rejection paths
 * (wrong key, tampering, replay) in-process, without root or a network. Its main use is checking that a GraalVM
 * native binary behaves like the JVM build, since reflection or FFM metadata gaps only show up at run time.
 */
final class SelfTest {
    private SelfTest() {}

    private static int failures;

    static int run() throws Exception {
        long t0 = System.nanoTime();
        byte[] aPriv = Keys.generatePrivateKey();
        byte[] bPriv = Keys.generatePrivateKey();
        byte[] aPub = Keys.publicKey(aPriv);
        byte[] bPub = Keys.publicKey(bPriv);
        check("public key derivation is deterministic", Arrays.equals(aPub, Keys.publicKey(aPriv)));
        check("base64 round trip", Arrays.equals(aPriv, Keys.decode(Keys.encode(aPriv))));

        byte[] m1 = new byte[NoiseHandshake.INIT_LEN];
        byte[] m2 = new byte[NoiseHandshake.RESPONSE_LEN];
        Session alice;
        Session bob;
        try (var a = new NoiseHandshake.Initiator(aPriv, bPub)) {
            a.writeInit(System.currentTimeMillis(), m1, 0);
            try (var b = NoiseHandshake.Responder.readInit(bPriv, m1, 0, m1.length)) {
                check("responder learns initiator's key", Arrays.equals(aPub, b.remoteStatic()));
                bob = new Session(2, 1, b.writeResponse(m2, 0), false, 0);
            }
            alice = new Session(1, 2, a.readResponse(m2, 0, m2.length), true, 0);
        }

        boolean rejected;
        try {
            NoiseHandshake.Responder.readInit(Keys.generatePrivateKey(), m1, 0, m1.length).close();
            rejected = false;
        } catch (java.security.GeneralSecurityException e) {
            rejected = true;
        }
        check("init for another key is rejected", rejected);

        byte[] packet = "selftest packet".getBytes();
        byte[] wire = new byte[packet.length + Messages.DATA_OVERHEAD];
        byte[] out = new byte[2048];
        int n = alice.seal(packet, 0, packet.length, wire);
        int m = bob.open(wire, n, out);
        check("encrypt/decrypt round trip", m == packet.length && Arrays.equals(packet, Arrays.copyOf(out, m)));
        check("replay is rejected", bob.open(wire, n, out) == -1);

        n = alice.seal(packet, 0, packet.length, wire);
        wire[n - 1] ^= 1;
        check("tampered packet is rejected", bob.open(wire, n, out) == -1); // exercises AEADBadTagException

        // Rough throughput figure (single thread, encrypt + decrypt of 1400-byte packets).
        byte[] big = new byte[1400];
        byte[] bigWire = new byte[big.length + Messages.DATA_OVERHEAD];
        int iterations = 20_000;
        long s0 = System.nanoTime();
        for (int i = 0; i < iterations; i++) {
            int len = alice.seal(big, 0, big.length, bigWire);
            if (bob.open(bigWire, len, out) != big.length) {
                check("bulk round trip", false);
                break;
            }
        }
        double secs = (System.nanoTime() - s0) / 1e9;
        System.out.printf("  throughput: %.0f Mbit/s (seal+open, one core, %d x %d B)%n",
                iterations * big.length * 8 / secs / 1e6, iterations, big.length);

        alice.destroy();
        bob.destroy();
        System.out.printf("%s in %d ms%n", failures == 0 ? "selftest OK" : failures + " FAILURE(S)",
                (System.nanoTime() - t0) / 1_000_000);
        return failures == 0 ? 0 : 1;
    }

    private static void check(String what, boolean ok) {
        System.out.println((ok ? "  ok    " : "  FAIL  ") + what);
        if (!ok) failures++;
    }
}
