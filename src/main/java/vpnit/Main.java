package vpnit;

import vpnit.engine.PlainTunnel;
import vpnit.sys.NetConfig;
import vpnit.sys.TunDevice;

import java.net.InetSocketAddress;
import java.nio.channels.DatagramChannel;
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
                  vpnit plain <ifname> <address/prefix> <listenPort> <peerHost:peerPort>   UNENCRYPTED tunnel (debug only)

                options:
                  -v, --verbose    debug logging
                """);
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

    static InetSocketAddress parseHostPort(String s) {
        int i = s.lastIndexOf(':');
        if (i <= 0) throw new IllegalArgumentException("expected host:port, got " + s);
        String host = s.substring(0, i);
        if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length() - 1); // [IPv6]:port
        return new InetSocketAddress(host, Integer.parseInt(s.substring(i + 1)));
    }
}
