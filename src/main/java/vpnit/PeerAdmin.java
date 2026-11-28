package vpnit;

import vpnit.crypto.Keys;
import vpnit.proto.Cidr;

import java.io.IOException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.GroupPrincipal;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Server-side peer management on the config file: picking a free address, appending a [Peer] section, removing one.
 * The running daemon is told separately over the control socket (see {@link Main}).
 */
final class PeerAdmin {
    private PeerAdmin() {}

    /** The interface's first IPv4 address, e.g. 10.99.0.1/24: the VPN subnet clients get addresses from. */
    static Cidr serverAddress(Config cfg) {
        for (String a : cfg.iface().addresses()) {
            Cidr c = Cidr.parse(a);
            if (!c.isIpv6()) return Cidr.parse(a.substring(0, a.indexOf('/')) + "/32");
        }
        throw new IllegalArgumentException("[Interface] has no IPv4 Address to hand out client addresses from");
    }

    static Cidr network(Config cfg) {
        for (String a : cfg.iface().addresses()) {
            Cidr c = Cidr.parse(a);
            if (!c.isIpv6()) return c;
        }
        throw new IllegalArgumentException("[Interface] has no IPv4 Address");
    }

    /** Lowest host address in the VPN subnet that isn't the server's and isn't inside any peer's AllowedIPs. */
    static byte[] allocateAddress(Config cfg) {
        Cidr net = network(cfg);
        byte[] server = addressBytes(serverAddress(cfg));
        long base = toLong(addressBytes(net));
        long size = 1L << (32 - net.prefix());
        for (long i = 1; i < size - 1; i++) { // skip the network and broadcast addresses
            byte[] candidate = fromLong(base + i);
            if (java.util.Arrays.equals(candidate, server)) continue;
            boolean taken = false;
            for (Config.PeerConfig p : cfg.peers()) {
                for (Cidr c : p.allowedIps()) {
                    if (c.prefix() > 0 && c.contains(candidate)) {
                        taken = true;
                        break;
                    }
                }
                if (taken) break;
            }
            if (!taken) return candidate;
        }
        throw new IllegalStateException("no free address left in " + net);
    }

    static Config.PeerConfig findPeer(Config cfg, String nameOrKey) {
        for (Config.PeerConfig p : cfg.peers()) {
            if (nameOrKey.equals(p.name()) || nameOrKey.equals(Keys.encode(p.publicKey()))) return p;
        }
        return null;
    }

    /** Appends a [Peer] section to the config file. */
    static void appendPeer(Path configFile, String name, byte[] publicKey, String allowedIps) throws IOException {
        String text = Files.readString(configFile);
        if (!text.endsWith("\n")) text += "\n";
        text += """

                [Peer]
                Name = %s
                PublicKey = %s
                AllowedIPs = %s
                """.formatted(name, Keys.encode(publicKey), allowedIps);
        Config.parse(text); // never write a file the daemon couldn't load
        writeAtomically(configFile, text);
    }

    /** Removes the [Peer] section with this public key. Returns false if there was none. */
    static boolean removePeer(Path configFile, byte[] publicKey) throws IOException {
        List<String> out = new ArrayList<>();
        List<String> section = new ArrayList<>();
        boolean removed = false;
        String text = Files.readString(configFile);
        for (String line : (text + "\n[End]").split("\n", -1)) {
            String t = line.strip();
            if (t.startsWith("[") && t.endsWith("]")) {
                if (isPeerWithKey(section, publicKey)) {
                    removed = true;
                    // also drop the blank line that separated it from the previous section
                    while (!out.isEmpty() && out.getLast().isBlank()) out.removeLast();
                    out.add("");
                } else {
                    out.addAll(section);
                }
                section.clear();
            }
            section.add(line);
        }
        if (!removed) return false;
        String result = String.join("\n", out).strip() + "\n";
        Config.parse(result);
        writeAtomically(configFile, result);
        return true;
    }

    private static boolean isPeerWithKey(List<String> section, byte[] publicKey) {
        if (section.isEmpty() || !section.getFirst().strip().equalsIgnoreCase("[peer]")) return false;
        for (String line : section) {
            int eq = line.indexOf('=');
            if (eq < 0) continue;
            String key = line.substring(0, eq).strip().toLowerCase(Locale.ROOT);
            if (key.equals("publickey")) {
                String v = line.substring(eq + 1);
                int hash = v.indexOf('#');
                if (hash >= 0) v = v.substring(0, hash);
                try {
                    return java.util.Arrays.equals(Keys.decode(v.strip()), publicKey);
                } catch (IllegalArgumentException e) {
                    return false;
                }
            }
        }
        return false;
    }

    /**
     * Replaces the file via a temp file + rename, so a crash never leaves half a config. Keeps the original
     * permissions and group (e.g. root:vpnit 0640, which the service needs to read it).
     */
    static void writeAtomically(Path file, String content) throws IOException {
        Path dir = file.toAbsolutePath().getParent();
        Path tmp = Files.createTempFile(dir, "." + file.getFileName(), ".tmp");
        try {
            Files.writeString(tmp, content);
            PosixFileAttributeView view = Files.getFileAttributeView(file, PosixFileAttributeView.class);
            if (view != null && Files.exists(file)) {
                PosixFileAttributes attrs = view.readAttributes();
                Files.setPosixFilePermissions(tmp, attrs.permissions());
                GroupPrincipal group = attrs.group();
                try {
                    Files.getFileAttributeView(tmp, PosixFileAttributeView.class).setGroup(group);
                } catch (IOException e) {
                    Log.warn("could not keep group %s on %s: %s", group.getName(), file, e.getMessage());
                }
            }
            try {
                Files.move(tmp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    static String format(byte[] addr) {
        try {
            return InetAddress.getByAddress(addr).getHostAddress();
        } catch (UnknownHostException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] addressBytes(Cidr c) {
        return InetAddress.ofLiteral(c.toString().substring(0, c.toString().indexOf('/'))).getAddress();
    }

    private static long toLong(byte[] a) {
        return ((a[0] & 0xffL) << 24) | ((a[1] & 0xffL) << 16) | ((a[2] & 0xffL) << 8) | (a[3] & 0xffL);
    }

    private static byte[] fromLong(long v) {
        return new byte[] {(byte) (v >>> 24), (byte) (v >>> 16), (byte) (v >>> 8), (byte) v};
    }
}
