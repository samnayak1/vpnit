package vpnit.sys;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Configures interfaces by running the {@code ip} command.
 *
 * <p>The "proper" way is rtnetlink sockets (what {@code ip} itself uses), which we could do via FFM later.
 * Shelling out keeps this readable and is exactly what wg-quick does.
 */
public final class NetConfig {
    private NetConfig() {}

    /** {@code ip addr add <cidr> dev <dev>}. The kernel also adds the "scope link" route for the subnet. */
    public static void addAddress(String dev, String cidr) throws IOException {
        ip("addr", "add", cidr, "dev", dev);
    }

    /** {@code ip link set dev <dev> mtu <mtu> up}. */
    public static void setMtuAndUp(String dev, int mtu) throws IOException {
        ip("link", "set", "dev", dev, "mtu", Integer.toString(mtu), "up");
    }

    /**
     * Turns off ICMP redirects for the interface. When a server forwards client-to-client traffic, the packet leaves
     * through the same TUN it arrived on, and the kernel would answer with "redirect: send it to the other client
     * directly". On a point-to-point tunnel that advice is useless, and it reveals topology. Best effort.
     *
     * <p>The kernel sends redirects if {@code conf/all/send_redirects} OR the per-device setting is 1, so a server must
     * also set {@code net.ipv4.conf.all.send_redirects=0} (scripts/server-setup.sh does). We don't change the
     * host-wide setting from here.
     */
    public static void disableRedirects(String dev) {
        try {
            java.nio.file.Files.writeString(java.nio.file.Path.of("/proc/sys/net/ipv4/conf", dev, "send_redirects"), "0");
        } catch (IOException | RuntimeException e) {
            vpnit.Log.debug("could not disable ICMP redirects on %s: %s", dev, e.getMessage());
        }
    }

    /** {@code ip route add <cidr> dev <dev>}. */
    public static void addRoute(String dev, String cidr) throws IOException {
        ip("route", "add", cidr, "dev", dev);
    }

    static void ip(String... args) throws IOException {
        List<String> cmd = new ArrayList<>();
        cmd.add("ip");
        cmd.addAll(List.of(args));
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();
        int rc;
        try {
            rc = p.waitFor();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted running " + String.join(" ", cmd), e);
        }
        if (rc != 0) {
            throw new IOException("`" + String.join(" ", cmd) + "` failed (exit " + rc + "): " + out);
        }
    }
}
