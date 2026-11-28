package vpnit.proto;

import vpnit.crypto.NoiseHandshake;

import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.nio.ByteOrder;

/**
 * Wire format. Every message starts with a 4-byte header: 1 type byte + 3 zero
 * bytes. Integers are little-endian.
 *
 * <pre>
 * INIT      (112 bytes)  type=1 | 0 0 0 | sender_index u32 | noise message 1 (104)
 * RESPONSE  ( 60 bytes)  type=2 | 0 0 0 | sender_index u32 | receiver_index u32 | noise message 2 (48)
 * DATA      (32+ bytes)  type=3 | 0 0 0 | receiver_index u32 | counter u64 | ChaCha20-Poly1305(ip packet) + tag (16)
 * </pre>
 *
 * A DATA message with an empty payload is a keepalive.
 *
 * <p>
 * Indexes: during a handshake each side picks a random 32-bit "local index" for
 * the new session and tells the
 * other side. Data messages then carry the <em>receiver's</em> index, so the
 * receiver finds the session with one
 * hash lookup instead of trying every key.
 */
public final class Messages {
    private Messages() {
    }

    public static final int TYPE_INIT = 1;
    public static final int TYPE_RESPONSE = 2;
    public static final int TYPE_DATA = 3;

    public static final int INIT_LEN = 8 + NoiseHandshake.INIT_LEN;
    public static final int RESPONSE_LEN = 12 + NoiseHandshake.RESPONSE_LEN;
    public static final int INIT_NOISE_OFFSET = 8;
    public static final int RESPONSE_NOISE_OFFSET = 12;

    public static final int DATA_HEADER_LEN = 16;
    public static final int TAG_LEN = 16;
    /**
     * Bytes added to each IP packet: header + AEAD tag. The outer IP+UDP headers
     * add 28 (IPv4) or 48 (IPv6) more.
     */
    public static final int DATA_OVERHEAD = DATA_HEADER_LEN + TAG_LEN;

    private static final VarHandle U32 = MethodHandles.byteArrayViewVarHandle(int[].class, ByteOrder.LITTLE_ENDIAN);
    private static final VarHandle U64 = MethodHandles.byteArrayViewVarHandle(long[].class, ByteOrder.LITTLE_ENDIAN);

    /** Returns the message type, or -1 if the header is malformed. */
    public static int type(byte[] b, int length) {
        if (length < 4 || b[1] != 0 || b[2] != 0 || b[3] != 0)
            return -1;
        return b[0] & 0xff;
    }

    private static void header(byte[] out, int type) {
        out[0] = (byte) type;
        out[1] = 0;
        out[2] = 0;
        out[3] = 0;
    }

    // ---- INIT
    public static void writeInitHeader(byte[] out, int senderIndex) {
        header(out, TYPE_INIT);
        U32.set(out, 4, senderIndex);
    }

    public static int initSender(byte[] b) {
        return (int) U32.get(b, 4);
    }

    // ---- RESPONSE
    public static void writeResponseHeader(byte[] out, int senderIndex, int receiverIndex) {
        header(out, TYPE_RESPONSE);
        U32.set(out, 4, senderIndex);
        U32.set(out, 8, receiverIndex);
    }

    public static int responseSender(byte[] b) {
        return (int) U32.get(b, 4);
    }

    public static int responseReceiver(byte[] b) {
        return (int) U32.get(b, 8);
    }

    public static void writeDataHeader(byte[] out, int receiverIndex, long counter) {
        header(out, TYPE_DATA);
        U32.set(out, 4, receiverIndex);
        U64.set(out, 8, counter);
    }

    // Read an unsigned 32-bit integer from offset 4.
    /*
     * +--------+--------+--------+
     * | type | index | ctr |
     * +--------+--------+--------+
     * 0          4       8
     * 
     */
    public static int dataReceiver(byte[] b) {
        return (int) U32.get(b, 4);
    }
//Read an unsigned 64-bit integer from offset 8.
// contain a packet counter (also called a nonce or sequence number).
    public static long dataCounter(byte[] b) {
        return (long) U64.get(b, 8);
    }
}
