package vpnit.engine;

import vpnit.crypto.Keys;
import vpnit.crypto.NoiseHandshake;
import vpnit.proto.Cidr;
import vpnit.proto.Session;

import java.net.InetSocketAddress;
import java.util.ArrayDeque;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Everything we know about one remote peer. Mutable state is guarded by {@code synchronized (peer)};
 * the timestamps are volatile because the hot paths read them without the lock.
 *
 * <p>Sessions (WireGuard's key rotation scheme):
 * <ul>
 *   <li>{@code current}: used for sending.</li>
 *   <li>{@code previous}: the session before current, still accepted for receiving so packets in flight during a
 *       rekey aren't lost.</li>
 *   <li>{@code next}: as responder, a session we've created but the initiator hasn't used yet. We don't send on it
 *       until we receive a data packet on it, which proves the initiator got our response ("key confirmation").</li>
 * </ul>
 */
final class Peer {
    static final long NEVER = Long.MIN_VALUE;

    /** A handshake we started and are waiting for a response to. */
    record Pending(NoiseHandshake.Initiator handshake, int localIndex, long sentNanos, long firstAttemptNanos) {}

    private final byte[] publicKey;
    private final String id;
    private final List<Cidr> allowedIps;
    private final int persistentKeepaliveSeconds;

    /** Where to send UDP. Known up front for a client's server; learned (and updated on roaming) for clients. */
    volatile InetSocketAddress endpoint;

    // ---- guarded by this

    /*
   peer.current  = session we actively use
peer.previous = old session kept temporarily
peer.next     = new session waiting for confirmation 

Receive Init -> Create Session -> peer.next -> Send Response -> Wait for encrypted packet -> Promote to peer.current
    
    */
    Session current;
    Session previous;
    Session next;
    Pending pending;
    long lastInitTimestamp = Long.MIN_VALUE;
    long lastInitReceivedNanos = NEVER;
    final ArrayDeque<byte[]> queue = new ArrayDeque<>();

    // ---- statistics (UDP bytes, like `wg show`)
    final AtomicLong rxBytes = new AtomicLong();
    final AtomicLong txBytes = new AtomicLong();

    // ---- timer bookkeeping
    volatile long lastSentNanos = NEVER;
    volatile long lastReceivedNanos = NEVER;
    volatile long lastDataReceivedNanos = NEVER;
    volatile long lastHandshakeNanos = NEVER;
    /** When we first sent data since we last heard from the peer (NEVER if we've heard back). */
    volatile long firstUnansweredSendNanos = NEVER;

    Peer(byte[] publicKey, List<Cidr> allowedIps, InetSocketAddress endpoint, int persistentKeepaliveSeconds) {
        this.publicKey = publicKey.clone();
        this.id = Keys.shortId(publicKey);
        this.allowedIps = List.copyOf(allowedIps);
        this.endpoint = endpoint;
        this.persistentKeepaliveSeconds = persistentKeepaliveSeconds;
    }

    byte[] publicKey() {
        return publicKey;
    }

    List<Cidr> allowedIps() {
        return allowedIps;
    }

    //conntrack only has a ttl so we need to keep alive seconds
    int persistentKeepaliveSeconds() {
        return persistentKeepaliveSeconds;
    }

    /** Nanoseconds since {@code then}, or Long.MAX_VALUE if it never happened. */
    static long since(long now, long then) {
        return then == NEVER ? Long.MAX_VALUE : now - then;
    }

    @Override
    public String toString() {
        return "peer(" + id + ")";
    }
}
