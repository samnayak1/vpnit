package vpnit.proto;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import vpnit.crypto.Keys;
import vpnit.crypto.NoiseHandshake;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class SessionTest {
    Session alice;
    Session bob;
    final byte[] packet = "pretend this is an IP packet".getBytes();
    final byte[] wire = new byte[packet.length + Messages.DATA_OVERHEAD];
    final byte[] out = new byte[2048];

    @BeforeEach
    void handshake() throws Exception {
        byte[] aPriv = Keys.generatePrivateKey();
        byte[] bPriv = Keys.generatePrivateKey();
        byte[] m1 = new byte[NoiseHandshake.INIT_LEN];
        byte[] m2 = new byte[NoiseHandshake.RESPONSE_LEN];
        try (var a = new NoiseHandshake.Initiator(aPriv, Keys.publicKey(bPriv))) {
            a.writeInit(1, m1, 0);
            try (var b = NoiseHandshake.Responder.readInit(bPriv, m1, 0, m1.length)) {
                bob = new Session(0xB0B, 0xA11CE, b.writeResponse(m2, 0), false, 0);
            }
            alice = new Session(0xA11CE, 0xB0B, a.readResponse(m2, 0, m2.length), true, 0);
        }
    }

    @Test
    void sealedMessageHasHeaderAndOpens() {
        int n = alice.seal(packet, 0, packet.length, wire);
        assertEquals(packet.length + Messages.DATA_OVERHEAD, n);
        assertEquals(Messages.TYPE_DATA, Messages.type(wire, n));
        assertEquals(0xB0B, Messages.dataReceiver(wire), "addressed to Bob's index");
        assertEquals(0, Messages.dataCounter(wire));

        int m = bob.open(wire, n, out);
        assertEquals(packet.length, m);
        assertArrayEquals(packet, Arrays.copyOf(out, m));
    }

    @Test
    void keepaliveIsEmptyDataMessage() {
        int n = alice.seal(new byte[0], 0, 0, wire);
        assertEquals(Messages.DATA_OVERHEAD, n);
        assertEquals(0, bob.open(wire, n, out));
    }

    @Test
    void replayIsRejected() {
        int n = alice.seal(packet, 0, packet.length, wire);
        assertTrue(bob.open(wire, n, out) > 0);
        assertEquals(-1, bob.open(wire, n, out), "same packet twice");
    }

    @Test
    void tamperedCiphertextIsRejected() {
        int n = alice.seal(packet, 0, packet.length, wire);
        wire[20] ^= 1;
        assertEquals(-1, bob.open(wire, n, out));
    }

    @Test
    void tamperedCounterIsRejected() {
        int n = alice.seal(packet, 0, packet.length, wire);
        wire[8] ^= 1; // counter is authenticated as associated data (and is the nonce)
        assertEquals(-1, bob.open(wire, n, out));
    }

    @Test
    void forgedPacketDoesNotPoisonReplayWindow() {
        int n = alice.seal(packet, 0, packet.length, wire);
        byte[] forged = wire.clone();
        forged[n - 1] ^= 1; // bad tag, same counter
        assertEquals(-1, bob.open(forged, n, out));
        assertEquals(packet.length, bob.open(wire, n, out), "the genuine packet still gets through");
    }

    @Test
    void outOfOrderDeliveryWorks() {
        byte[][] msgs = new byte[3][];
        int[] lens = new int[3];
        for (int i = 0; i < 3; i++) {
            msgs[i] = new byte[wire.length];
            lens[i] = alice.seal(packet, 0, packet.length, msgs[i]);
        }
        assertTrue(bob.open(msgs[2], lens[2], out) > 0);
        assertTrue(bob.open(msgs[0], lens[0], out) > 0);
        assertTrue(bob.open(msgs[1], lens[1], out) > 0);
    }

    @Test
    void destroyedSessionRefusesToWork() {
        int n = alice.seal(packet, 0, packet.length, wire);
        bob.destroy();
        assertEquals(-1, bob.open(wire, n, out));
        alice.destroy();
        assertEquals(-1, alice.seal(packet, 0, packet.length, wire));
    }
}
