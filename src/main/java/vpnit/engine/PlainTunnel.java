package vpnit.engine;

import vpnit.Log;
import vpnit.sys.PacketDevice;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;

/**
 * UNENCRYPTED tunnel: TUN packets are sent as-is inside UDP. This is the original TunTunnel idea, kept as a
 * debugging/learning mode (compare its tcpdump output with the encrypted mode). Never use it on a real network.
 */
public final class PlainTunnel {
    private final PacketDevice tun;
    private final DatagramChannel udp;
    private final InetSocketAddress peer;

    public PlainTunnel(PacketDevice tun, DatagramChannel udp, InetSocketAddress peer) {
        this.tun = tun;
        this.udp = udp;
        this.peer = peer;
    }

    /** Runs both directions; returns only on error. */
    public void run() throws IOException {
        Thread tunToUdp = Thread.ofPlatform().name("tun-to-udp").daemon(true).start(() -> {
            byte[] buf = new byte[65535];
            try {
                while (true) {
                    int n = tun.read(buf);
                    udp.send(ByteBuffer.wrap(buf, 0, n), peer);
                }
            } catch (IOException e) {
                Log.warn("TUN->UDP loop stopped: %s", e.getMessage());
            }
        });

        ByteBuffer in = ByteBuffer.allocate(65535);
        try {
            while (tunToUdp.isAlive()) {
                in.clear();
                SocketAddress from = udp.receive(in);
                // Crude source filter. Anyone who can spoof the peer's IP can inject packets: this is
                // exactly the problem the encrypted mode solves with authentication.
                if (!peer.equals(from)) continue;
                tun.write(in.array(), 0, in.position());
            }
        } finally {
            tunToUdp.interrupt();
        }
    }
}
