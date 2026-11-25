package vpnit;

import vpnit.crypto.Keys;
import vpnit.engine.Clock;
import vpnit.engine.Device;
import vpnit.engine.PlainTunnel;
import vpnit.proto.Cidr;
import vpnit.sys.NetConfig;
import vpnit.sys.Routing;
import vpnit.sys.TunDevice;

import java.io.BufferedReader;
import java.io.IOException;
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
            case "status" -> status(args);
            case "selftest" -> System.exit(SelfTest.run());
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
                  vpnit status [ifname]        show peers, handshakes and traffic of running interfaces
                  vpnit selftest               check crypto and protocol in-process (no root needed)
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
        Routing routing = null;
        ControlSocket control = null;
        Device device = null;
        try {
            for (String addr : ifc.addresses()) NetConfig.addAddress(tun.name(), addr);
            NetConfig.setMtuAndUp(tun.name(), ifc.mtu());
            NetConfig.disableRedirects(tun.name());

            DatagramChannel udp = DatagramChannel.open().bind(new InetSocketAddress(ifc.listenPort()));
            int port = ((InetSocketAddress) udp.getLocalAddress()).getPort();

            device = new Device(ifc.privateKey(), cfg.peers(), tun, udp, Clock.SYSTEM);
            Log.info("%s up: address %s, mtu %d, UDP port %d", tun.name(), String.join(",", ifc.addresses()), ifc.mtu(), port);
            Log.info("public key %s, %d peer(s)", Keys.encode(Keys.publicKey(ifc.privateKey())), cfg.peers().size());

            // Routes need the actual UDP port (for the full-tunnel exception rule), so they come after bind().
            List<Cidr> allowed = cfg.peers().stream().flatMap(p -> p.allowedIps().stream()).toList();
            routing = new Routing(tun.name(), ifc.addresses(), allowed, port);
            routing.apply();

            Device d = device;
            try {
                control = ControlSocket.start(tun.name(), d::status);
            } catch (IOException e) {
                Log.warn("control socket disabled (%s); `vpnit status` won't work. Set VPNIT_RUN_DIR to change its directory.",
                        e.getMessage());
            }
        } catch (Exception e) {
            cleanup(control, device, routing, tun);
            throw e;
        }

        final ControlSocket c = control;
        final Device d = device;
        final Routing r = routing;
        Runtime.getRuntime().addShutdownHook(new Thread(() -> cleanup(c, d, r, tun), "shutdown"));
        device.start();
        device.awaitStop();
    }

    private static void cleanup(ControlSocket control, Device device, Routing routing, TunDevice tun) {
        if (control != null) control.close();
        if (device != null) device.close();
        if (routing != null) routing.close();
        try {
            tun.close();
        } catch (IOException ignored) {
        }
    }

    private static void status(List<String> args) throws Exception {
        List<Path> sockets = args.isEmpty()
                ? ControlSocket.listSockets()
                : List.of(ControlSocket.socketPath(args.getFirst()));
        if (sockets.isEmpty()) {
            System.err.println("no running vpnit interfaces found in " + ControlSocket.runDir());
            System.exit(1);
        }
        boolean first = true;
        for (Path s : sockets) {
            if (!first) System.out.println();
            first = false;
            try {
                System.out.print(ControlSocket.query(s, "status"));
            } catch (IOException e) {
                System.err.println(s + ": cannot connect (" + e.getMessage() + "); is it running, and are you root?");
            }
        }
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
