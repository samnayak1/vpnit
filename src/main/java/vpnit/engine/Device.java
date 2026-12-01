package vpnit.engine;

import vpnit.Config;
import vpnit.Log;
import vpnit.crypto.Keys;
import vpnit.crypto.NoiseHandshake;
import vpnit.proto.Messages;
import vpnit.proto.Session;
import vpnit.sys.PacketDevice;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.nio.channels.DatagramChannel;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;


/*

local os -> TUN interface ->  onTunPacket() ->  encrypt/session -> outgoing UDP packet ->  onUdpPacket() ->  decrypt/session -> TUN interface -> local os
 
 */

//void close() throws Exception, which gets called automatically when a resource is declared inside a try-with-resources block to prevent resource leaks.
public final class Device implements AutoCloseable {
    //copying constansts from wireguard
    static final long REKEY_AFTER_TIME = TimeUnit.SECONDS.toNanos(120);
    static final long REJECT_AFTER_TIME = TimeUnit.SECONDS.toNanos(180);
    static final long REKEY_TIMEOUT = TimeUnit.SECONDS.toNanos(5);
    static final long REKEY_ATTEMPT_TIME = TimeUnit.SECONDS.toNanos(90);
    static final long KEEPALIVE_TIMEOUT = TimeUnit.SECONDS.toNanos(10);

    static final long INIT_MIN_INTERVAL = TimeUnit.MILLISECONDS.toNanos(20);
    static final int MAX_QUEUED_PACKETS = 128;
    private static final long TICK_MILLIS = 250;
    private static final int MAX_PACKET = 65535;

    /** What a receiver index refers to: a live session, or (session == null) a handshake we initiated. */
    private record IndexEntry(Peer peer, Session session) {}

    private final byte[] privateKey;
    // Peers can be added and removed while running (`vpnit peer add/remove`). Readers on the hot paths just see the
    // current list/map/router; writers hold peerAdminLock and publish a fresh Router.
    private final List<Peer> peers = new CopyOnWriteArrayList<>();
    private final Map<String, Peer> peersByKey = new ConcurrentHashMap<>();
    private volatile Router router;
    private final Object peerAdminLock = new Object();
    private final PacketDevice tun;
    private final DatagramChannel udp;
    private final Clock clock;
    private final ConcurrentHashMap<Integer, IndexEntry> indexes = new ConcurrentHashMap<>();
    private final SecureRandom random = new SecureRandom();
    private final ThreadLocal<byte[]> sendBuffer = ThreadLocal.withInitial(() -> new byte[MAX_PACKET + Messages.DATA_OVERHEAD]);
    private final CountDownLatch stopped = new CountDownLatch(1);
    private volatile boolean running;

    public Device(byte[] privateKey, List<Config.PeerConfig> peerConfigs, PacketDevice tun, DatagramChannel udp, Clock clock) {
        this.privateKey = privateKey.clone();
        this.tun = tun;
        this.udp = udp;
        this.clock = clock;
        for (Config.PeerConfig pc : peerConfigs) {
            Peer p = newPeer(pc);
            if (peersByKey.put(Keys.encode(pc.publicKey()), p) != null) {
                throw new IllegalArgumentException("duplicate peer " + p);
            }
            peers.add(p);
        }
        this.router = new Router(peers);
    }

    private static Peer newPeer(Config.PeerConfig pc) {
        InetSocketAddress ep = pc.endpoint() == null ? null : vpnit.Main.parseHostPort(pc.endpoint());
        if (ep != null && ep.isUnresolved()) throw new IllegalArgumentException("cannot resolve endpoint " + pc.endpoint());
        return new Peer(pc.publicKey(), pc.allowedIps(), ep, pc.persistentKeepalive());
    }

    // =====================================================================================================
    // Live peer management
    // =====================================================================================================

    /** Adds a peer while running. Throws if the key already exists or its AllowedIPs overlap another peer's. */
    public void addPeer(Config.PeerConfig pc) {
        synchronized (peerAdminLock) {
            String key = Keys.encode(pc.publicKey());
            if (peersByKey.containsKey(key)) throw new IllegalArgumentException("peer already exists: " + key);
            Peer p = newPeer(pc);
            List<Peer> next = new ArrayList<>(peers);
            next.add(p);
            Router r = new Router(next); // validates AllowedIPs before anything changes
            peers.add(p);
            peersByKey.put(key, p);
            router = r;
            Log.info("%s added (allowed ips %s)", p, pc.allowedIps());
        }
    }

    /** Removes a peer while running and wipes its sessions. Returns false if there was no such peer. */
    public boolean removePeer(byte[] publicKey) {
        Peer p;
        synchronized (peerAdminLock) {
            p = peersByKey.remove(Keys.encode(publicKey));
            if (p == null) return false;
            peers.remove(p);
            router = new Router(peers);
        }
        synchronized (p) {
            discard(p.current);
            discard(p.previous);
            discard(p.next);
            p.current = p.previous = p.next = null;
            if (p.pending != null) {
                indexes.remove(p.pending.localIndex());
                p.pending.handshake().close();
                p.pending = null;
            }
            p.queue.clear();
        }
        Log.info("%s removed", p);
        return true;
    }

    /** Live numbers for one peer. {@code handshakeSecondsAgo} is -1 if there has never been a handshake. */
    public record PeerStats(String publicKey, String endpoint, long handshakeSecondsAgo, long rxBytes, long txBytes,
                            boolean sessionActive) {}

    public List<PeerStats> peerStats() {
        long now = clock.nanos();
        List<PeerStats> out = new ArrayList<>();
        for (Peer p : peers) {
            InetSocketAddress ep = p.endpoint;
            long hs = p.lastHandshakeNanos;
            boolean active;
            synchronized (p) {
                active = p.current != null && !p.current.isDestroyed();
            }
            out.add(new PeerStats(Keys.encode(p.publicKey()),
                    ep == null ? null : ep.getAddress().getHostAddress() + ":" + ep.getPort(),
                    hs == Peer.NEVER ? -1 : TimeUnit.NANOSECONDS.toSeconds(now - hs),
                    p.rxBytes.get(), p.txBytes.get(), active));
        }
        return out;
    }

    /** One tab-separated line per peer for `vpnit peer list`: key, endpoint, handshake seconds ago, rx, tx. */
    public String peerTable() {
        StringBuilder sb = new StringBuilder();
        for (PeerStats s : peerStats()) {
            sb.append(s.publicKey()).append('\t').append(s.endpoint() == null ? "-" : s.endpoint()).append('\t')
                    .append(s.handshakeSecondsAgo()).append('\t').append(s.rxBytes()).append('\t')
                    .append(s.txBytes()).append('\n');
        }
        return sb.toString();
    }

    public void start() {
        start(true);
    }

    /** Starts 3 platform threads (which are 1 to 1 system threads)
     * 
     * one for reading from TUN interface and sending to UDP
     * one for reading from UDP and sending to TUN interface
     * one for timers (handshake retries, keepalives, rekeying)
     */
    void start(boolean withTimers) {
        running = true;
        Thread.ofPlatform().name("tun-reader").daemon(true).start(this::tunLoop);
        Thread.ofPlatform().name("udp-reader").daemon(true).start(this::udpLoop);
        if (withTimers) Thread.ofPlatform().name("timers").daemon(true).start(this::timerLoop);
        // Peers with PersistentKeepalive connect immediately instead of waiting for traffic.
        for (Peer p : peers) {
            if (p.persistentKeepaliveSeconds() > 0 && p.endpoint != null) {
                 initiateHandshake(p);
            }
        }
    }

    public void awaitStop() throws InterruptedException {
        stopped.await();
    }



    private void tunLoop() {
        byte[] buf = new byte[MAX_PACKET];
        try {
            while (running) {
                int n = tun.read(buf); //copies tun into dst
                try {
                    onTunPacket(buf, n);
                } catch (RuntimeException e) {
                    Log.warn("error handling outgoing packet: %s", e);
                }
            }
        } catch (IOException e) {
            if (running) Log.warn("TUN read failed, stopping: %s", e.getMessage());
        } finally {
            close();
        }
    }

    private void udpLoop() {
        ByteBuffer bb = ByteBuffer.allocate(MAX_PACKET);
        byte[] plain = new byte[MAX_PACKET];
        while (running) {
            InetSocketAddress from;
            try {
                bb.clear();
                from = (InetSocketAddress) udp.receive(bb);
            } catch (ClosedChannelException e) {
                break;
            } catch (IOException e) {
                Log.warn("UDP receive failed: %s", e.getMessage());
                continue;
            }
            try {
                onUdpPacket(bb.array(), bb.position(), from, plain);
            } catch (IOException | RuntimeException e) {
                Log.warn("error handling packet from %s: %s", from, e);
            }
        }
        close();
    }

    private void timerLoop() {
        while (running) {
            try {
                Thread.sleep(TICK_MILLIS);
                tick();
            } catch (InterruptedException e) {
                return;
            } catch (RuntimeException e) {
                Log.warn("timer error: %s", e);
            }
        }
    }


    // Outgoing: TUN -> UDP
  

    void onTunPacket(byte[] buf, int n) {
        int len = IpPacket.length(buf, n);
        if (len < 0) return;
        int v = IpPacket.version(buf);
        Peer peer = router.lookup(buf, IpPacket.destinationOffset(v), IpPacket.addressLength(v));
        if (peer == null) {
            Log.debug("no peer for destination, dropping packet");
            return;
        }
        sendData(peer, buf, 0, len);
    }

    /** Encrypts and sends, or queues the packet and starts a handshake if there's no usable session. */
    private void sendData(Peer peer, byte[] buf, int off, int len) {
        long now = clock.nanos();
        Session s;
        boolean initiate = false;
        synchronized (peer) {
            s = usableSendSession(peer, now);
            if (s == null) {
                if (peer.queue.size() >= MAX_QUEUED_PACKETS) {
                    peer.queue.removeFirst();
                }
                byte[] copy = new byte[len];
                System.arraycopy(buf, off, copy, 0, len);
                peer.queue.addLast(copy); //queue just incase the old keys expired
                initiate = peer.next == null;
            } else if (s.isInitiator()
                    && (now - s.createdNanos() >= REKEY_AFTER_TIME || s.messagesSent() >= Session.REKEY_AFTER_MESSAGES)) {
                initiate = true; // keep using the old session until the new one is ready
            }
        }
        if (s != null) transmit(peer, s, buf, off, len, now);
        if (initiate) initiateHandshake(peer);
    }

    private void sendKeepalive(Peer peer) {
        long now = clock.nanos();
        Session s;
        synchronized (peer) {
            s = usableSendSession(peer, now);
        }
        if (s != null) transmit(peer, s, new byte[0], 0, 0, now);
        else initiateHandshake(peer);
    }

    private static Session usableSendSession(Peer peer, long now) {
        Session s = peer.current;
        if (s == null || s.isDestroyed()) return null;
        if (now - s.createdNanos() >= REJECT_AFTER_TIME) return null;
        if (s.messagesSent() >= Session.REJECT_AFTER_MESSAGES) return null;
        return s;
    }

    private void transmit(Peer peer, Session s, byte[] buf, int off, int len, long now) {
        InetSocketAddress ep = peer.endpoint;
        if (ep == null) return;
        byte[] out = sendBuffer.get();
        int n = s.seal(buf, off, len, out);
        if (n < 0) return;
        try {
            udp.send(ByteBuffer.wrap(out, 0, n), ep);
            peer.lastSentNanos = now;
            peer.txBytes.addAndGet(n);
            if (len > 0 && peer.firstUnansweredSendNanos == Peer.NEVER) peer.firstUnansweredSendNanos = now;
        } catch (IOException e) {
            Log.debug("UDP send to %s failed: %s", ep, e.getMessage());
        }
    }

  

    /** Starts (or retries) a handshake, at most once per REKEY_TIMEOUT. Needs a known endpoint. */
    void initiateHandshake(Peer peer) {

        //ep will hold the peer's UDP endpoint:
        InetSocketAddress ep;
        byte[] msg = new byte[Messages.INIT_LEN];

        //lock the peer to avoid races between tun, udp and timers threads
        synchronized (peer) {
            ep = peer.endpoint;
            if (ep == null) return; //a server that hasn't heard from this client yet
            long now = clock.nanos();
            Peer.Pending old = peer.pending;

            //avoid sending too often
            if (old != null && now - old.sentNanos() < REKEY_TIMEOUT) return;
            long firstAttempt = old != null ? old.firstAttemptNanos() : now;
            if (old != null) { //destroy previous attempt
                indexes.remove(old.localIndex());
                old.handshake().close();
            }
            int index = allocateIndex(peer);
            var hs = new NoiseHandshake.Initiator(privateKey, peer.publicKey());
            Messages.writeInitHeader(msg, index);
            hs.writeInit(clock.wallNanos(), msg, Messages.INIT_NOISE_OFFSET);
            peer.pending = new Peer.Pending(hs, index, now, firstAttempt);
           // We've sent a handshake initiation, but the handshake isn't finished yet.
        }
        Log.debug("%s: sending handshake init to %s", peer, ep);
        sendRaw(peer, msg, ep);
    }

    private void handleInit(byte[] buf, int len, InetSocketAddress from) {
        if (len != Messages.INIT_LEN) return;
        NoiseHandshake.Responder r;
        try {
            r = NoiseHandshake.Responder.readInit(
                 privateKey,
                 buf,
                 Messages.INIT_NOISE_OFFSET,
                 NoiseHandshake.INIT_LEN
                );
        } catch (GeneralSecurityException e) {
            Log.debug("dropping invalid handshake init from %s: %s", from, e.getMessage());
            return;
        }
        try (r) {
            Peer peer = peersByKey.get(Keys.encode(r.remoteStatic()));
            if (peer == null) {
                Log.debug("handshake init from unknown key %s at %s", Keys.shortId(r.remoteStatic()), from);
                return;
            }
            long now = clock.nanos();
            byte[] resp = new byte[Messages.RESPONSE_LEN];
            synchronized (peer) {
                if (r.timestamp() <= peer.lastInitTimestamp) {
                    Log.debug("%s: replayed/old handshake init ignored", peer);
                    return;
                }
                if (Peer.since(now, peer.lastInitReceivedNanos) < INIT_MIN_INTERVAL) {
                    Log.debug("%s: handshake init flood ignored", peer);
                    return;
                }
                int index = allocateIndex(peer);
                NoiseHandshake.Transport t;
                try {
                    t = r.writeResponse(resp, Messages.RESPONSE_NOISE_OFFSET);
                } catch (GeneralSecurityException e) {
                    indexes.remove(index);
                    return;
                }
                Session s = new Session(index, Messages.initSender(buf), t, false, now);
                indexes.put(index, new IndexEntry(peer, s));
                peer.lastInitTimestamp = r.timestamp();
                peer.lastInitReceivedNanos = now;
                discard(peer.next);
                peer.next = s;
                peer.endpoint = from;
                peer.rxBytes.addAndGet(len);
                Messages.writeResponseHeader(resp, index, Messages.initSender(buf));
            }
            Log.debug("%s: handshake init from %s accepted, sending response", peer, from);
            sendRaw(peer, resp, from);
        }
    }

    //receives the response and turns a pending handshake into an active VPN session.
    private void handleResponse(byte[] buf, int len, InetSocketAddress from) {
        if (len != Messages.RESPONSE_LEN) {
               return;
            }
        int ourIndex = Messages.responseReceiver(buf);
        IndexEntry entry = indexes.get(ourIndex);
        //Ensure it's still pending
        if (entry == null || entry.session() != null) return;
        Peer peer = entry.peer();
        long now = clock.nanos();
        Session s;
        List<byte[]> queued;
        synchronized (peer) {
            Peer.Pending pending = peer.pending;
            if (pending == null || pending.localIndex() != ourIndex) { 
                return;
             }
            NoiseHandshake.Transport t;
            try {

                //Complete the Noise handshake
                t = pending
                .handshake()
                .readResponse(buf,
                     Messages.RESPONSE_NOISE_OFFSET, 
                     NoiseHandshake.RESPONSE_LEN);
            } catch (GeneralSecurityException e) {
                Log.debug("%s: invalid handshake response from %s: %s", peer, from, e.getMessage());
                return; // the retry timer will send a fresh init
            }
            pending.handshake().close();
            peer.pending = null;
            s = new Session(ourIndex, Messages.responseSender(buf), t, true, now);
            indexes.put(ourIndex, new IndexEntry(peer, s));
            discard(peer.previous);
            peer.previous = peer.current;
            peer.current = s;
            peer.endpoint = from;
            peer.lastHandshakeNanos = now;
            peer.lastReceivedNanos = now;
            peer.firstUnansweredSendNanos = Peer.NEVER;
            peer.rxBytes.addAndGet(len);
            queued = drainQueue(peer);
        }
        Log.info("%s: handshake complete (we initiated), endpoint %s", peer, from);
        if (queued.isEmpty()) {
            transmit(peer, s, new byte[0], 0, 0, now); // keepalive: lets the responder confirm the session
        } else {
            for (byte[] p : queued) transmit(peer, s, p, 0, p.length, now);
        }
    }

 
    // Incoming: UDP -> TUN
 

    void onUdpPacket(byte[] buf, int len, InetSocketAddress from, byte[] plain) throws IOException {
        switch (Messages.type(buf, len)) {
            case Messages.TYPE_INIT -> handleInit(buf, len, from);
            case Messages.TYPE_RESPONSE -> handleResponse(buf, len, from);
            case Messages.TYPE_DATA -> handleData(buf, len, from, plain);
            default -> Log.debug("dropping unknown message from %s", from);
        }
    }

    private void handleData(byte[] buf, int len, InetSocketAddress from, byte[] plain) throws IOException {
        if (len < Messages.DATA_OVERHEAD) {
            return;
        }
        IndexEntry entry = indexes.get(Messages.dataReceiver(buf));
        if (entry == null || entry.session() == null) {
            return;
        }
        Session s = entry.session();
        Peer peer = entry.peer();
        long now = clock.nanos();
        if (now - s.createdNanos() >= REJECT_AFTER_TIME){
              return;
            }

        int n = s.open(buf, len, plain);
        if (n < 0) return; // forged, corrupted, or replayed: drop silently

        // ---- authenticated from here on
        List<byte[]> queued = List.of();
        Session sendWith = null;
        synchronized (peer) {
            if (s == peer.next) {
                // Key confirmation: the initiator is using the session we created, so we may send on it too.
                discard(peer.previous);
                peer.previous = peer.current;
                peer.current = s;
                peer.next = null;
                peer.lastHandshakeNanos = now;
                queued = drainQueue(peer);
                sendWith = s;
                Log.info("%s: handshake complete (we responded), endpoint %s", peer, from);
            }
            if (!from.equals(peer.endpoint)) {
                if (peer.endpoint != null) Log.info("%s: roamed from %s to %s", peer, peer.endpoint, from);
                peer.endpoint = from; // safe: the packet just proved it came from this peer
            }
        }
        peer.lastReceivedNanos = now;
        peer.firstUnansweredSendNanos = Peer.NEVER;
        peer.rxBytes.addAndGet(len);
        for (byte[] p : queued) transmit(peer, sendWith, p, 0, p.length, now);

        if (n == 0) return; // keepalive

        int ipLen = IpPacket.length(plain, n);
        if (ipLen < 0) {
            Log.debug("%s: decrypted packet is not valid IP", peer);
            return;
        }
        int v = IpPacket.version(plain);
        if (router.lookup(plain, IpPacket.sourceOffset(v), IpPacket.addressLength(v)) != peer) {
            Log.debug("%s: source address not in its AllowedIPs, dropping", peer);
            return;
        }
        peer.lastDataReceivedNanos = now;
        tun.write(plain, 0, ipLen);
    }

    /** Called every 250 ms. */
    void tick() {
        long now = clock.nanos();
        for (Peer peer : peers) {
            boolean initiate = false;
            boolean keepalive = false;
            synchronized (peer) {
                // Expire old sessions: keys older than REJECT_AFTER_TIME are never used again.
                if (peer.current != null && now - peer.current.createdNanos() >= REJECT_AFTER_TIME) {
                    discard(peer.current);
                    peer.current = null;
                }
                if (peer.previous != null && now - peer.previous.createdNanos() >= REJECT_AFTER_TIME) {
                    discard(peer.previous);
                    peer.previous = null;
                }
                if (peer.next != null && now - peer.next.createdNanos() >= REJECT_AFTER_TIME) {
                    discard(peer.next);
                    peer.next = null;
                }

                // Rekeying means creating a new set of encryption keys while a connection is already established.
                Peer.Pending pending = peer.pending;
                if (pending != null) {
                    if (now - pending.firstAttemptNanos() >= REKEY_ATTEMPT_TIME) {
                        Log.info("%s: no handshake response for %ds, giving up (queued packets dropped)",
                                peer, TimeUnit.NANOSECONDS.toSeconds(REKEY_ATTEMPT_TIME));
                        indexes.remove(pending.localIndex());
                        pending.handshake().close();
                        peer.pending = null;
                        peer.queue.clear();
                    } else if (now - pending.sentNanos() >= REKEY_TIMEOUT) {
                        initiate = true;
                    }
                } else if (peer.current != null && peer.current.isInitiator()
                        && now - peer.current.createdNanos() >= REKEY_AFTER_TIME) {
                    initiate = true;
                } else if (peer.firstUnansweredSendNanos != Peer.NEVER
                        && now - peer.firstUnansweredSendNanos >= KEEPALIVE_TIMEOUT + REKEY_TIMEOUT) {
                    // We sent data and heard nothing for 15 s, although the peer sends a keepalive within 10 s of
                    // receiving data. Our session is probably dead on its side (e.g. the server restarted and lost
                    // its keys), so start a new handshake instead of waiting up to 2 minutes for the regular rekey.
                    Log.info("%s: no reply for %ds, starting a new handshake", peer,
                            TimeUnit.NANOSECONDS.toSeconds(KEEPALIVE_TIMEOUT + REKEY_TIMEOUT));
                    peer.firstUnansweredSendNanos = Peer.NEVER;
                    initiate = true;
                }

                // 3. Passive keepalive: we received data but have sent nothing since, so tell the peer we're alive.
                if (peer.current != null && peer.lastDataReceivedNanos != Peer.NEVER
                        && (peer.lastSentNanos == Peer.NEVER || peer.lastSentNanos < peer.lastDataReceivedNanos)
                        && now - peer.lastDataReceivedNanos >= KEEPALIVE_TIMEOUT) {
                    keepalive = true;
                }

                // 4. Persistent keepalive: keep NAT/conntrack mappings open even when idle.
                int pk = peer.persistentKeepaliveSeconds();
                if (pk > 0 && Peer.since(now, peer.lastSentNanos) >= TimeUnit.SECONDS.toNanos(pk)) {
                    keepalive = true;
                }
            }
            if (initiate) initiateHandshake(peer);
            if (keepalive) sendKeepalive(peer);
        }
    }

   
//--------------------------------helpers below

    /** Picks an unused random index and reserves it as a pending-handshake entry. */
    private int allocateIndex(Peer peer) {
        while (true) {
            int i = random.nextInt();
            if (indexes.putIfAbsent(i, new IndexEntry(peer, null)) == null) return i;
        }
    }

    private void discard(Session s) {
        if (s == null) return;
        indexes.remove(s.localIndex());
        s.destroy();
    }

    private static List<byte[]> drainQueue(Peer peer) {
        if (peer.queue.isEmpty()) return List.of();
        List<byte[]> out = new ArrayList<>(peer.queue);
        peer.queue.clear();
        return out;
    }

    private void sendRaw(Peer peer, byte[] msg, InetSocketAddress to) {
        try {
            udp.send(ByteBuffer.wrap(msg), to);
            peer.txBytes.addAndGet(msg.length);
        } catch (IOException e) {
            Log.debug("UDP send to %s failed: %s", to, e.getMessage());
        }
    }

    // ---- for tests
    Peer peer(byte[] publicKey) {
        return peersByKey.get(Keys.encode(publicKey));
    }

   

    public String status() {
        long now = clock.nanos();
        StringBuilder sb = new StringBuilder();
        sb.append("interface: ").append(tun.name()).append('\n');
        sb.append("  public key: ").append(Keys.encode(Keys.publicKey(privateKey))).append('\n');
        try {
            sb.append("  listening port: ").append(((InetSocketAddress) udp.getLocalAddress()).getPort()).append('\n');
        } catch (IOException e) {
            sb.append("  listening port: (closed)\n");
        }
        for (Peer p : peers) {
            InetSocketAddress ep = p.endpoint;
            sb.append('\n');
            sb.append("peer: ").append(Keys.encode(p.publicKey())).append('\n');
            sb.append("  endpoint: ").append(ep == null ? "(none yet)" : ep.getAddress().getHostAddress() + ":" + ep.getPort()).append('\n');
            sb.append("  allowed ips: ").append(p.allowedIps().isEmpty() ? "(none)"
                    : String.join(", ", p.allowedIps().stream().map(Object::toString).toList())).append('\n');
            long hs = p.lastHandshakeNanos;
            sb.append("  latest handshake: ").append(hs == Peer.NEVER ? "never" : ago(now - hs)).append('\n');
            sb.append("  transfer: ").append(bytes(p.rxBytes.get())).append(" received, ")
                    .append(bytes(p.txBytes.get())).append(" sent\n");
            if (p.persistentKeepaliveSeconds() > 0) {
                sb.append("  persistent keepalive: every ").append(p.persistentKeepaliveSeconds()).append(" seconds\n");
            }
            synchronized (p) {
                Session s = p.current;
                sb.append("  session: ");
                if (s != null) {
                    sb.append("active, ").append(s.isInitiator() ? "we initiated" : "they initiated")
                            .append(", key age ").append(ago(now - s.createdNanos()).replace(" ago", ""));
                } else {
                    sb.append("none");
                }
                if (p.pending != null) sb.append(" (handshake in progress)");
                if (!p.queue.isEmpty()) sb.append(", ").append(p.queue.size()).append(" packet(s) queued");
                sb.append('\n');
            }
        }
        return sb.toString();
    }

    private static String ago(long nanos) {
        long s = TimeUnit.NANOSECONDS.toSeconds(nanos);
        if (s < 60) return s + " second" + (s == 1 ? "" : "s") + " ago";
        long m = s / 60;
        return m + " minute" + (m == 1 ? "" : "s") + ", " + (s % 60) + " seconds ago";
    }

    private static String bytes(long b) {
        if (b < 1024) return b + " B";
        String[] units = {"KiB", "MiB", "GiB", "TiB"};
        double v = b;
        int i = -1;
        do {
            v /= 1024;
            i++;
        } while (v >= 1024 && i < units.length - 1);
        return String.format("%.2f %s", v, units[i]);
    }

    @Override
    public void close() {
        if (!running && stopped.getCount() == 0) return;
        running = false;
        try {
            udp.close();
        } catch (IOException ignored) {
        }
        try {
            tun.close();
        } catch (IOException ignored) {
        }
        for (Peer p : peers) {
            synchronized (p) {
                discard(p.current);
                discard(p.previous);
                discard(p.next);
                p.current = p.previous = p.next = null;
                if (p.pending != null) {
                    p.pending.handshake().close();
                    p.pending = null;
                }
                p.queue.clear();
            }
        }
        java.util.Arrays.fill(privateKey, (byte) 0);
        stopped.countDown();
    }
}
