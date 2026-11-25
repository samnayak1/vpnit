package vpnit.sys;

import vpnit.Log;
import vpnit.proto.Cidr;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Installs the routes implied by the peers' AllowedIPs, and removes what it added on shutdown.
 *
 * <p><b>Split tunnel</b> (no /0 in AllowedIPs): one {@code ip route add <cidr> dev <tun>} per prefix, except prefixes
 * already covered by the interface's own subnet (the kernel added that "scope link" route with the address).
 *
 * <p><b>Full tunnel</b> (0.0.0.0/0 and/or ::/0): we must not replace the main table's default route, or the
 * encrypted UDP packets would themselves be routed into the tunnel (a loop). Instead, policy routing:
 * <pre>
 *   ip route add default dev &lt;tun&gt; table 51820
 *   ip rule add pref 32760 ipproto udp sport &lt;listen port&gt; lookup main     # our own encrypted UDP: normal routing
 *   ip rule add pref 32761 lookup main suppress_prefixlength 0               # main, but ignoring its default route
 *   ip rule add pref 32762 lookup 51820                                      # everything else: the tunnel
 * </pre>
 * wg-quick does the same with a firewall mark on its socket instead of matching the source port; matching the port
 * avoids needing SO_MARK on Java's DatagramChannel (which doesn't expose its file descriptor).
 * Rule 32761 keeps LAN and other specific routes working.
 */
public final class Routing implements AutoCloseable {
    public static final int TABLE = 51820;
    private static final int PREF_OWN_UDP = 32760;
    private static final int PREF_MAIN_NO_DEFAULT = 32761;
    private static final int PREF_TUNNEL = 32762;

    private final String dev;
    private final List<Cidr> connected;
    private final Set<Cidr> allowed;
    private final int listenPort;
    private final List<String[]> undo = new ArrayList<>();
    private boolean closed;

    public Routing(String dev, List<String> addresses, List<Cidr> allowedIps, int listenPort) {
        this.dev = dev;
        this.connected = addresses.stream().map(Cidr::parse).toList();
        this.allowed = new LinkedHashSet<>(allowedIps);
        this.listenPort = listenPort;
    }

    public void apply() throws IOException {
        boolean full4 = false;
        boolean full6 = false;
        for (Cidr c : allowed) {
            if (c.prefix() == 0) {
                if (c.isIpv6()) full6 = true;
                else full4 = true;
            } else if (connected.stream().noneMatch(n -> n.covers(c))) {
                // Routes on `dev` vanish when the TUN device is closed, so they need no undo entry.
                NetConfig.ip(family(c), "route", "replace", c.toString(), "dev", dev);
                Log.info("route %s dev %s", c, dev);
            }
        }
        if (full4) fullTunnel("-4");
        if (full6) fullTunnel("-6");
        if (full4 && !full6) {
            Log.warn("IPv4 is fully tunneled but IPv6 is not: IPv6 traffic bypasses the VPN. "
                    + "Add ::/0 to AllowedIPs to tunnel (or, without an IPv6 address, blackhole) it.");
        }
    }

    private void fullTunnel(String fam) throws IOException {
        // Remove leftovers from a previous run that crashed before cleaning up.
        for (int pref : new int[] {PREF_OWN_UDP, PREF_MAIN_NO_DEFAULT, PREF_TUNNEL}) {
            try {
                NetConfig.ip(fam, "rule", "del", "pref", Integer.toString(pref));
            } catch (IOException ignored) {
                // no such rule: fine
            }
        }
        NetConfig.ip(fam, "route", "replace", "default", "dev", dev, "table", Integer.toString(TABLE));
        addRule(fam, PREF_OWN_UDP, "ipproto", "udp", "sport", Integer.toString(listenPort), "lookup", "main");
        addRule(fam, PREF_MAIN_NO_DEFAULT, "lookup", "main", "suppress_prefixlength", "0");
        addRule(fam, PREF_TUNNEL, "lookup", Integer.toString(TABLE));
        Log.info("full tunnel (%s): all traffic except our UDP port %d now goes through %s",
                fam.equals("-4") ? "IPv4" : "IPv6", listenPort, dev);
        if (fam.equals("-4")) warnIfStrictRpFilter();
    }

    private void addRule(String fam, int pref, String... selectorAndAction) throws IOException {
        List<String> args = new ArrayList<>(List.of(fam, "rule", "add", "pref", Integer.toString(pref)));
        args.addAll(List.of(selectorAndAction));
        NetConfig.ip(args.toArray(String[]::new));
        undo.add(new String[] {fam, "rule", "del", "pref", Integer.toString(pref)});
    }

    /**
     * Strict reverse-path filtering (rp_filter=1) drops replies whose source would, by the routing table, be reached
     * via a different interface than the one they arrived on, which is the case for the server's encrypted replies
     * once the default goes through the tunnel. Loose mode (2, Ubuntu's default) is fine.
     */
    private static void warnIfStrictRpFilter() {
        try {
            String v = Files.readString(Path.of("/proc/sys/net/ipv4/conf/all/rp_filter")).trim();
            if (v.equals("1")) {
                Log.warn("net.ipv4.conf.all.rp_filter=1 (strict) may drop tunnel replies; set it to 2 (loose)");
            }
        } catch (IOException ignored) {
        }
    }

    private static String family(Cidr c) {
        return c.isIpv6() ? "-6" : "-4";
    }

    /** Removes the rules we added (in reverse order). Safe to call more than once. */
    @Override
    public synchronized void close() {
        if (closed) return;
        closed = true;
        for (int i = undo.size() - 1; i >= 0; i--) {
            try {
                NetConfig.ip(undo.get(i));
            } catch (IOException e) {
                Log.warn("cleanup failed: %s", e.getMessage());
            }
        }
        undo.clear();
    }
}
