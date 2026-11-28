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


Noise Protocol IK handshake for a VPN-like application. Its purpose is to:

a. Mutually authenticate peers using Curve25519 keys.
b. Establish shared session keys.
c. Produce encrypted transport ciphers for sending and receiving traffic afterward.

Initiator knows the responder's static public key ahead of time. That is what IK is

step 1: intialtor writeInit()


step 2: responder readInit() and writeResponse()

step 3: initiator readResponse() then split()



*/
public final class NoiseHandshake {
    private NoiseHandshake() {}

    public static final String PROTOCOL = "Noise_IK_25519_ChaChaPoly_SHA256";
    /** 

Both sides must use the same value for prologue

protocol identifier and version string.
 */
    private static final byte[] PROLOGUE = "vpnit/1".getBytes(StandardCharsets.US_ASCII);

    //A Curve25519 public key is always 32 bytes, 
    private static final int DH_LEN = 32;
    //and ChaCha20-Poly1305 produces a 16-byte tag.
    private static final int TAG_LEN = 16;

    //because a Java long is 8 bytes, we can use that to send a timestamp in the init payload
    public static final int INIT_PAYLOAD_LEN = 8;

    public static final int INIT_LEN = DH_LEN + (DH_LEN + TAG_LEN) + (INIT_PAYLOAD_LEN + TAG_LEN);

    public static final int RESPONSE_LEN = DH_LEN + TAG_LEN;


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


    //what is split that you ask...

    //Once the handshake is complete- convert the handshake state into transport-state cipher keys. 

    /*
    send key  CipherState send;
   receive key CipherState receive;
  

    
    */
 private static Transport split(HandshakeState hs) throws GeneralSecurityException {
        if (hs.getAction() != HandshakeState.SPLIT) throw new GeneralSecurityException("handshake not complete");
        CipherStatePair pair = hs.split(); // noise-java already swaps the pair for the responder
        return new Transport(pair.getSender(), pair.getReceiver());
    }

 
    public static final class Initiator implements AutoCloseable {
        private final HandshakeState hs;

        public Initiator(byte[] localPrivateKey, byte[] remotePublicKey) {
            hs = newState(HandshakeState.INITIATOR, localPrivateKey);
            hs.getRemotePublicKey().setPublicKey(remotePublicKey, 0);
            hs.start();
        }

 
        public void writeInit(long timestamp, byte[] out, int offset) {
            //init puts a timestamp
            byte[] payload = ByteBuffer.allocate(INIT_PAYLOAD_LEN).putLong(timestamp).array();
            try {
                int n = hs.writeMessage(out, offset, payload, 0, payload.length);
                if (n != INIT_LEN) throw new IllegalStateException("unexpected init length " + n);
            } catch (ShortBufferException e) {
                throw new IllegalArgumentException("output buffer too small", e);
            }
        }

     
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
