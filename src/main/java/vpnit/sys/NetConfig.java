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
