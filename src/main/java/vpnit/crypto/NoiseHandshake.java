package vpnit.crypto;

import com.southernstorm.noise.protocol.CipherState;
import com.southernstorm.noise.protocol.CipherStatePair;
import com.southernstorm.noise.protocol.HandshakeState;

import javax.crypto.BadPaddingException;
import javax.crypto.ShortBufferException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;

/**
 * The Noise IK handshake (the pattern WireGuard uses), via noise-java.
 *
 * <pre>
 *   IK:
 *     &lt;- s                  (pre-message: the initiator already knows the responder's static key)
 *     ...
 *     -&gt; e, es, s, ss        message 1 (init):     ephemeral key, initiator's static key (encrypted), payload
 *     &lt;- e, ee, se          message 2 (response): ephemeral key, payload
 * </pre>
 *
 * After message 2 both sides "split" into two transport keys: one per direction. The four DH operations
 * (es, ss, ee, se) give mutual authentication and forward secrecy (ee: ephemeral-ephemeral).
 *
 * <p>Message 1 carries an 8-byte timestamp. The responder rejects any init whose timestamp is not newer than the
 * last one it accepted from that peer, so a recorded init can't be replayed to reset the session.
 */
public final class NoiseHandshake {
    private NoiseHandshake() {}

    public static final String PROTOCOL = "Noise_IK_25519_ChaChaPoly_SHA256";
    /** Mixed into the handshake hash: a different prologue means a failed handshake, so versions can't mix. */
    private static final byte[] PROLOGUE = "vpnit/1".getBytes(StandardCharsets.US_ASCII);

    private static final int DH_LEN = 32;
    private static final int TAG_LEN = 16;
    public static final int INIT_PAYLOAD_LEN = 8;
    /** e (32) + encrypted s (32 + tag) + encrypted payload (8 + tag) = 104 */
    public static final int INIT_LEN = DH_LEN + (DH_LEN + TAG_LEN) + (INIT_PAYLOAD_LEN + TAG_LEN);
    /** e (32) + encrypted empty payload (tag) = 48 */
    public static final int RESPONSE_LEN = DH_LEN + TAG_LEN;

    /** Per-direction transport ciphers produced by a completed handshake. */
    public record Transport(CipherState send, CipherState receive) {}

    private static HandshakeState newState(int role, byte[] localPrivateKey) {
        HandshakeState hs;
        try {
            hs = new HandshakeState(PROTOCOL, role);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
        hs.setPrologue(PROLOGUE, 0, PROLOGUE.length);
        hs.getLocalKeyPair().setPrivateKey(localPrivateKey, 0);
        return hs;
    }

    private static Transport split(HandshakeState hs) throws GeneralSecurityException {
        if (hs.getAction() != HandshakeState.SPLIT) throw new GeneralSecurityException("handshake not complete");
        CipherStatePair pair = hs.split(); // noise-java already swaps the pair for the responder
        return new Transport(pair.getSender(), pair.getReceiver());
    }

    /** Initiator side: writes message 1, then consumes message 2. */
    public static final class Initiator implements AutoCloseable {
        private final HandshakeState hs;

        public Initiator(byte[] localPrivateKey, byte[] remotePublicKey) {
            hs = newState(HandshakeState.INITIATOR, localPrivateKey);
            hs.getRemotePublicKey().setPublicKey(remotePublicKey, 0);
            hs.start();
        }

        /** Writes the {@link #INIT_LEN}-byte Noise message 1 into {@code out} at {@code offset}. */
        public void writeInit(long timestamp, byte[] out, int offset) {
            byte[] payload = ByteBuffer.allocate(INIT_PAYLOAD_LEN).putLong(timestamp).array();
            try {
                int n = hs.writeMessage(out, offset, payload, 0, payload.length);
                if (n != INIT_LEN) throw new IllegalStateException("unexpected init length " + n);
            } catch (ShortBufferException e) {
                throw new IllegalArgumentException("output buffer too small", e);
            }
        }

        /** Consumes Noise message 2. Throws if it doesn't authenticate (wrong key, tampered, wrong state). */
        public Transport readResponse(byte[] msg, int offset, int length) throws GeneralSecurityException {
            if (length != RESPONSE_LEN) throw new GeneralSecurityException("bad response length " + length);
            if (hs.getAction() != HandshakeState.READ_MESSAGE) throw new GeneralSecurityException("not expecting a response");
            byte[] payload = new byte[64];
            int n;
            try {
                n = hs.readMessage(msg, offset, length, payload, 0);
            } catch (ShortBufferException | BadPaddingException e) {
                throw new GeneralSecurityException("response failed to authenticate", e);
            }
            if (n != 0) throw new GeneralSecurityException("unexpected response payload");
            return split(hs);
        }

        @Override
        public void close() {
            hs.destroy();
        }
    }

    /** Responder side: consumes message 1 (learning who the initiator is), then writes message 2. */
    public static final class Responder implements AutoCloseable {
        private final HandshakeState hs;
        private final byte[] remoteStatic = new byte[Keys.KEY_LEN];
        private final long timestamp;

        private Responder(HandshakeState hs, long timestamp) {
            this.hs = hs;
            this.timestamp = timestamp;
            hs.getRemotePublicKey().getPublicKey(remoteStatic, 0);
        }

        /**
         * Consumes Noise message 1. On success the initiator has proven it holds the private key for
         * {@link #remoteStatic()}; the caller must still check that key is a configured peer.
         */
        public static Responder readInit(byte[] localPrivateKey, byte[] msg, int offset, int length)
                throws GeneralSecurityException {
            if (length != INIT_LEN) throw new GeneralSecurityException("bad init length " + length);
            HandshakeState hs = newState(HandshakeState.RESPONDER, localPrivateKey);
            try {
                hs.start();
                byte[] payload = new byte[64];
                int n;
                try {
                    n = hs.readMessage(msg, offset, length, payload, 0);
                } catch (ShortBufferException | BadPaddingException e) {
                    throw new GeneralSecurityException("init failed to authenticate", e);
                }
                if (n != INIT_PAYLOAD_LEN) throw new GeneralSecurityException("bad init payload");
                if (hs.getAction() != HandshakeState.WRITE_MESSAGE) throw new GeneralSecurityException("bad state");
                return new Responder(hs, ByteBuffer.wrap(payload, 0, n).getLong());
            } catch (GeneralSecurityException | RuntimeException e) {
                hs.destroy();
                throw e;
            }
        }

        public byte[] remoteStatic() {
            return remoteStatic.clone();
        }

        public long timestamp() {
            return timestamp;
        }

        /** Writes the {@link #RESPONSE_LEN}-byte Noise message 2 and returns the session's transport ciphers. */
        public Transport writeResponse(byte[] out, int offset) throws GeneralSecurityException {
            try {
                int n = hs.writeMessage(out, offset, new byte[0], 0, 0);
                if (n != RESPONSE_LEN) throw new IllegalStateException("unexpected response length " + n);
            } catch (ShortBufferException e) {
                throw new IllegalArgumentException("output buffer too small", e);
            }
            return split(hs);
        }

        @Override
        public void close() {
            hs.destroy();
        }
    }
}
