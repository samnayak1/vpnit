package vpnit;

import vpnit.crypto.Keys;
import vpnit.engine.Clock;
import vpnit.engine.Device;
import vpnit.proto.Cidr;
import vpnit.sys.NetConfig;
import vpnit.sys.Routing;
import vpnit.sys.TunDevice;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.channels.DatagramChannel;
import java.util.ArrayList;
import java.util.List;

/**
 * One running VPN interface: TUN device + addresses + routes + {@link Device} + control socket.
 * Used by `vpnit up` (until killed) and by the web UI (Connect / Disconnect).
 */
public final class Tunnel implements UiServer.Connection {
    private final Config config;
    private final TunDevice tun;
    private Device device;
    private Routing routing;
    private ControlSocket control;
    private boolean closed;

    private Tunnel(Config config, TunDevice tun) {
        this.config = config;
        this.tun = tun;
    }

    /** Brings the interface up and starts the engine. Undoes everything if any step fails. */
    public static Tunnel start(Config cfg) throws Exception {
        Config.Interface ifc = cfg.iface();
        Tunnel t = new Tunnel(cfg, TunDevice.open(ifc.name()));
        try {
            for (String addr : ifc.addresses()) NetConfig.addAddress(t.tun.name(), addr);
            NetConfig.setMtuAndUp(t.tun.name(), ifc.mtu());
            NetConfig.disableRedirects(t.tun.name());

            DatagramChannel udp = DatagramChannel.open().bind(new InetSocketAddress(ifc.listenPort()));
            int port = ((InetSocketAddress) udp.getLocalAddress()).getPort();

            t.device = new Device(ifc.privateKey(), cfg.peers(), t.tun, udp, Clock.SYSTEM);
            Log.info("%s up: address %s, mtu %d, UDP port %d", t.tun.name(), String.join(",", ifc.addresses()), ifc.mtu(), port);
            Log.info("public key %s, %d peer(s)", Keys.encode(Keys.publicKey(ifc.privateKey())), cfg.peers().size());

            // Routes need the actual UDP port (for the full-tunnel exception rule), so they come after bind().
            List<Cidr> allowed = cfg.peers().stream().flatMap(p -> p.allowedIps().stream()).toList();
            t.routing = new Routing(t.tun.name(), ifc.addresses(), allowed, port);
            t.routing.apply();

            try {
                t.control = ControlSocket.start(t.tun.name(), t::handle);
            } catch (IOException e) {
                Log.warn("control socket disabled (%s); `vpnit status` and `vpnit peer` won't reach this interface. "
                        + "Set VPNIT_RUN_DIR to change its directory.", e.getMessage());
            }
            t.device.start();
            return t;
        } catch (Exception e) {
            t.close();
            throw e;
        }
    }

    public Device device() {
        return device;
    }

    @Override
    public String interfaceName() {
        return tun.name();
    }

    @Override
    public List<Device.PeerStats> peerStats() {
        return device.peerStats();
    }

    public void awaitStop() throws InterruptedException {
        device.awaitStop();
    }

    /** Control-socket commands. */
    String handle(String line) {
        String[] a = line.trim().split("\\s+");
        return switch (a[0]) {
            case "status" -> device.status();
            case "peers" -> device.peerTable();
            case "add-peer" -> {
                // add-peer <public key> <allowed-ips,comma,separated> [persistent-keepalive]
                if (a.length < 3) throw new IllegalArgumentException("usage: add-peer KEY CIDR[,CIDR] [KEEPALIVE]");
                List<Cidr> allowed = new ArrayList<>();
                for (String c : a[2].split(",")) allowed.add(Cidr.parse(c));
                List<Cidr> subnets = config.iface().addresses().stream().map(Cidr::parse).toList();
                for (Cidr c : allowed) {
                    if (subnets.stream().noneMatch(n -> n.covers(c))) {
                        throw new IllegalArgumentException(c + " is outside this interface's subnet; it needs a route, "
                                + "so restart the service instead of adding it live");
                    }
                }
                int keepalive = a.length > 3 ? Integer.parseInt(a[3]) : 0;
                device.addPeer(new Config.PeerConfig(Keys.decode(a[1]), allowed, null, keepalive));
                yield "ok\n";
            }
            case "remove-peer" -> {
                if (a.length != 2) throw new IllegalArgumentException("usage: remove-peer KEY");
                yield device.removePeer(Keys.decode(a[1])) ? "ok\n" : "error: no such peer\n";
            }
            default -> "error: unknown command '" + a[0] + "'\n";
        };
    }

    /** Stops the engine and removes everything this tunnel added. Safe to call more than once. */
    @Override
    public synchronized void close() {
        if (closed) return;
        closed = true;
        if (control != null) control.close();
        if (device != null) device.close();
        if (routing != null) routing.close();
        try {
            tun.close();
        } catch (IOException ignored) {
        }
        Log.info("%s down", tun.name());
    }
}
