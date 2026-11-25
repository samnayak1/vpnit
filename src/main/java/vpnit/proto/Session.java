package vpnit.proto;

import com.southernstorm.noise.protocol.CipherState;
import vpnit.crypto.NoiseHandshake;

import javax.crypto.BadPaddingException;
import javax.crypto.ShortBufferException;

/**
 * One set of transport keys from one completed handshake, plus counters and the replay window.
 *
 * <p>Each DATA message is ChaCha20-Poly1305 with:
 * <ul>
 *   <li>nonce = the explicit 64-bit counter in the header (never reused: we stop at {@link #REJECT_AFTER_MESSAGES})</li>
 *   <li>associated data = the 16-byte header, so the index and counter can't be altered without detection</li>
 * </ul>
 * Noise's own transport mode uses an implicit counter that assumes in-order, lossless delivery. Over UDP we send the
 * counter explicitly and set it with {@link CipherState#setNonce} per packet, just like WireGuard.
 *
 * <p>Threading: sending and receiving use separate locks so the TUN thread and the UDP thread don't contend.
 */
public final class Session {
    /** Start a new handshake well before counters could run out. */
    public static final long REKEY_AFTER_MESSAGES = 1L << 60;
    /** Hard limit: never encrypt with a counter at or beyond this. */
    public static final long REJECT_AFTER_MESSAGES = Long.MAX_VALUE - (1L << 13);

    private final int localIndex;
    private final int remoteIndex;
    private final boolean initiator;
    private final long createdNanos;

    private final Object sendLock = new Object();
    private final CipherState send;
    private final byte[] sendAd = new byte[Messages.DATA_HEADER_LEN];
    private long nextCounter;

    private final Object receiveLock = new Object();
    private final CipherState receive;
    private final byte[] receiveAd = new byte[Messages.DATA_HEADER_LEN];
    private final ReplayWindow window = new ReplayWindow();

    private volatile boolean destroyed;

    public Session(int localIndex, int remoteIndex, NoiseHandshake.Transport transport, boolean initiator, long createdNanos) {
        this.localIndex = localIndex;
        this.remoteIndex = remoteIndex;
        this.send = transport.send();
        this.receive = transport.receive();
        this.initiator = initiator;
        this.createdNanos = createdNanos;
    }

    public int localIndex() { return localIndex; }
    public int remoteIndex() { return remoteIndex; }
    /** True if we started the handshake that created this session. Only the initiator rekeys on a timer. */
    public boolean isInitiator() { return initiator; }
    public long createdNanos() { return createdNanos; }

    public long messagesSent() {
        synchronized (sendLock) {
            return nextCounter;
        }
    }

    /**
     * Encrypts an IP packet (or nothing, for a keepalive) into a complete DATA message in {@code out}.
     *
     * @return the message length, or -1 if this session must not send any more
     */
    public int seal(byte[] plain, int offset, int length, byte[] out) {
        synchronized (sendLock) {
            if (destroyed || nextCounter >= REJECT_AFTER_MESSAGES) return -1;
            long counter = nextCounter++;
            Messages.writeDataHeader(out, remoteIndex, counter);
            System.arraycopy(out, 0, sendAd, 0, Messages.DATA_HEADER_LEN);
            send.setNonce(counter);
            try {
                return Messages.DATA_HEADER_LEN
                        + send.encryptWithAd(sendAd, plain, offset, out, Messages.DATA_HEADER_LEN, length);
            } catch (ShortBufferException e) {
                throw new IllegalArgumentException("output buffer too small", e);
            }
        }
    }

    /**
     * Authenticates and decrypts a DATA message addressed to this session.
     *
     * @return the plaintext length (0 for a keepalive), or -1 if the message is forged, corrupted, or replayed
     */
    public int open(byte[] msg, int length, byte[] out) {
        if (length < Messages.DATA_OVERHEAD) return -1;
        synchronized (receiveLock) {
            if (destroyed) return -1;
            long counter = Messages.dataCounter(msg);
            if (!window.canAccept(counter)) return -1; // cheap check before spending CPU on decryption
            System.arraycopy(msg, 0, receiveAd, 0, Messages.DATA_HEADER_LEN);
            receive.setNonce(counter);
            int n;
            try {
                n = receive.decryptWithAd(receiveAd, msg, Messages.DATA_HEADER_LEN, out, 0,
                        length - Messages.DATA_HEADER_LEN);
            } catch (BadPaddingException e) {
                return -1; // authentication tag mismatch
            } catch (ShortBufferException e) {
                throw new IllegalArgumentException("output buffer too small", e);
            }
            // Only now, after the tag verified, may the packet move the replay window.
            return window.accept(counter) ? n : -1;
        }
    }

    /** Wipes the key material. Safe to call more than once. */
    public void destroy() {
        destroyed = true;
        synchronized (sendLock) {
            send.destroy();
        }
        synchronized (receiveLock) {
            receive.destroy();
        }
    }

    public boolean isDestroyed() {
        return destroyed;
    }

    @Override
    public String toString() {
        return String.format("Session[local=%08x remote=%08x %s]", localIndex, remoteIndex, initiator ? "initiator" : "responder");
    }
}
