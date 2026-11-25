package vpnit;

import vpnit.crypto.Keys;
import vpnit.engine.Clock;
import vpnit.engine.Device;
import vpnit.engine.PlainTunnel;
import vpnit.sys.NetConfig;
import vpnit.sys.TunDevice;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.InetSocketAddress;
import java.nio.channels.DatagramChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

public final class Main {
    private Main() {}

    public static void main(String[] argv) throws Exception {
        List<String> args = new ArrayList<>(List.of(argv));
        if (args.remove("-v") | args.remove("--verbose")) Log.setDebug(true);
        if (args.isEmpty()) {
            usage();
            System.exit(2);
        }
        String cmd = args.removeFirst();
        switch (cmd) {
            case "genkey" -> System.out.println(Keys.encode(Keys.generatePrivateKey()));
            case "pubkey" -> pubkey();
            case "up" -> {
                if (args.size() != 1) {
                    usage();
                    System.exit(2);
                }
                up(Path.of(args.getFirst()));
            }
            case "plain" -> plain(args);
            default -> {
                usage();
                System.exit(2);
            }
        }
    }

    private static void usage() {
        System.err.println("""
                usage:
                  vpnit genkey                 print a new private key
                  vpnit pubkey < private.key   print the public key for a private key read from stdin
                  vpnit up <config-file>       create the interface and run the VPN (needs CAP_NET_ADMIN)
                  vpnit plain <ifname> <address/prefix> <listenPort> <peerHost:peerPort>
                                               UNENCRYPTED tunnel, for debugging only

                options:
                  -v, --verbose    debug logging (or VPNIT_DEBUG=1)
                """);
    }

    private static void pubkey() throws Exception {
        String line = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.US_ASCII)).readLine();
        if (line == null) throw new IllegalArgumentException("expected a private key on stdin");
        System.out.println(Keys.encode(Keys.publicKey(Keys.decode(line))));
    }

    private static void up(Path configFile) throws Exception {
        Config cfg = Config.load(configFile);
        Config.Interface ifc = cfg.iface();

        TunDevice tun = TunDevice.open(ifc.name());
        for (String addr : ifc.addresses()) NetConfig.addAddress(tun.name(), addr);
        NetConfig.setMtuAndUp(tun.name(), ifc.mtu());

        DatagramChannel udp = DatagramChannel.open().bind(new InetSocketAddress(ifc.listenPort()));
        int port = ((InetSocketAddress) udp.getLocalAddress()).getPort();

        Device device = new Device(ifc.privateKey(), cfg.peers(), tun, udp, Clock.SYSTEM);
        Runtime.getRuntime().addShutdownHook(new Thread(device::close, "shutdown"));

        Log.info("%s up: address %s, mtu %d, UDP port %d", tun.name(), String.join(",", ifc.addresses()), ifc.mtu(), port);
        Log.info("public key %s, %d peer(s)", Keys.encode(Keys.publicKey(ifc.privateKey())), cfg.peers().size());
        device.start();
        device.awaitStop();
    }

    /** M1: the original TunTunnel, now with automatic interface configuration. */
    private static void plain(List<String> a) throws Exception {
        if (a.size() != 4) {
            usage();
            System.exit(2);
        }
        String ifName = a.get(0);
        String address = a.get(1);
        int listenPort = Integer.parseInt(a.get(2));
        InetSocketAddress peer = parseHostPort(a.get(3));

        TunDevice tun = TunDevice.open(ifName);
        NetConfig.addAddress(tun.name(), address);
        NetConfig.setMtuAndUp(tun.name(), 1420);
        DatagramChannel udp = DatagramChannel.open().bind(new InetSocketAddress(listenPort));
        Log.warn("PLAIN MODE: traffic is NOT encrypted or authenticated");
        Log.info("%s up with %s, UDP :%d <-> %s", tun.name(), address, listenPort, peer);
        new PlainTunnel(tun, udp, peer).run();
    }

    /** Parses and resolves (DNS) "host:port" or "[v6]:port". */
    public static InetSocketAddress parseHostPort(String s) {
        InetSocketAddress u = parseHostPortUnresolved(s);
        return new InetSocketAddress(u.getHostString(), u.getPort());
    }

    /** Parses "host:port" or "[v6]:port" without any DNS lookup. */
    public static InetSocketAddress parseHostPortUnresolved(String s) {
        int i = s.lastIndexOf(':');
        if (i <= 0) throw new IllegalArgumentException("expected host:port, got " + s);
        String host = s.substring(0, i);
        if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length() - 1);
        int port;
        try {
            port = Integer.parseInt(s.substring(i + 1));
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("bad port in " + s);
        }
        if (port < 1 || port > 65535) throw new IllegalArgumentException("port out of range in " + s);
        return InetSocketAddress.createUnresolved(host, port);
    }
}
