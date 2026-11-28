package vpnit.crypto;

import com.southernstorm.noise.protocol.DHState;
import com.southernstorm.noise.protocol.Noise;

import java.security.NoSuchAlgorithmException;
import java.util.Base64;

/** Curve25519 (X25519) static keys similar to how it is in wireguard */
public final class Keys {
    private Keys() {}

    public static final int KEY_LEN = 32;

    public static byte[] generatePrivateKey() {
        DHState dh = newDH();
        try {
            dh.generateKeyPair();
            byte[] priv = new byte[KEY_LEN];
            dh.getPrivateKey(priv, 0);
            return priv;
        } finally {
            dh.destroy();
        }
    }

    //from private key, compute the public key.
    public static byte[] publicKey(byte[] privateKey) {
        checkLength(privateKey);
        DHState dh = newDH();
        try {
            dh.setPrivateKey(privateKey, 0); // also computes the public key
            byte[] pub = new byte[KEY_LEN];
            dh.getPublicKey(pub, 0);
            return pub;
        } finally {
            dh.destroy();
        }
    }

    public static String encode(byte[] key) {
        return Base64.getEncoder().encodeToString(key);
    }

    public static byte[] decode(String base64) {
        byte[] k;
        try {
            k = Base64.getDecoder().decode(base64.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("key is not valid Base64");
        }
        checkLength(k);
        return k;
    }

    /** Short printable form of a public key for logs, e.g. "x5Pq3Gk1". */
    public static String shortId(byte[] publicKey) {
        return encode(publicKey).substring(0, 8);
    }

    private static void checkLength(byte[] k) {
        if (k.length != KEY_LEN) throw new IllegalArgumentException("key must be 32 bytes, got " + k.length);
    }

    //from the function description, this "creates a Diffie-Hellman object from its Noise protocol name."
    private static DHState newDH() {
        try {
            return Noise.createDH("25519");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
