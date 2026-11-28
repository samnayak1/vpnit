package vpnit;

import java.io.IOException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.function.Function;
import java.util.stream.Stream;

/**
 * A Unix domain socket the running daemon listens on, so `vpnit status` (a separate process) can ask it questions.
 * Same idea as WireGuard's /var/run/wireguard/&lt;iface&gt;.sock.
 *
 * <p>Protocol: the client sends one line ("status"), the server writes the reply and closes the connection.
 * The socket file is mode 0600 inside a 0700 directory: status output includes peer endpoints, which only the owner
 * (normally root) should see.
 */
public final class ControlSocket implements AutoCloseable {
    private final Path path;
    private final ServerSocketChannel server;

    private ControlSocket(Path path, ServerSocketChannel server) {
        this.path = path;
        this.server = server;
    }

    /** {@code $VPNIT_RUN_DIR}, or /run/vpnit. */
    public static Path runDir() {
        String env = System.getenv("VPNIT_RUN_DIR");
        return Path.of(env != null && !env.isBlank() ? env : "/run/vpnit");
    }

    static Path socketPath(String ifname) {
        return runDir().resolve(ifname + ".sock");
    }

    /**
     * @param handler maps one command line (e.g. "status", "add-peer KEY 10.99.0.5/32") to its reply. An exception
     *                becomes an "error: ..." reply, so a bad command can't kill the daemon.
     */
    public static ControlSocket start(String ifname, Function<String, String> handler) throws IOException {
        Path dir = runDir();
        if (!Files.isDirectory(dir)) {
            Files.createDirectories(dir, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        }
        Path path = socketPath(ifname);
        // A leftover socket file from a crashed run would make bind() fail. Opening the TUN device already succeeded,
        // so no other live instance owns this interface name.
        Files.deleteIfExists(path);
        ServerSocketChannel server = ServerSocketChannel.open(StandardProtocolFamily.UNIX);
        server.bind(UnixDomainSocketAddress.of(path));
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));

        ControlSocket cs = new ControlSocket(path, server);
        Thread.ofPlatform().name("control").daemon(true).start(() -> cs.serve(handler));
        return cs;
    }

    private void serve(Function<String, String> handler) {
        while (server.isOpen()) {
            try (SocketChannel client = server.accept()) {
                String cmd = readLine(client);
                String reply;
                try {
                    reply = handler.apply(cmd);
                } catch (RuntimeException e) {
                    reply = "error: " + e.getMessage() + "\n";
                }
                ByteBuffer out = ByteBuffer.wrap(reply.getBytes(StandardCharsets.UTF_8));
                while (out.hasRemaining()) client.write(out);
            } catch (IOException e) {
                if (server.isOpen()) Log.debug("control socket: %s", e.getMessage());
            }
        }
    }

    private static String readLine(SocketChannel ch) throws IOException {
        ByteBuffer in = ByteBuffer.allocate(1024);
        while (in.hasRemaining()) {
            if (ch.read(in) < 0) break;
            byte[] a = in.array();
            for (int i = 0; i < in.position(); i++) {
                if (a[i] == '\n') return new String(a, 0, i, StandardCharsets.UTF_8).trim();
            }
        }
        return new String(in.array(), 0, in.position(), StandardCharsets.UTF_8).trim();
    }

    /** Client side: sends one command to a running daemon and returns its reply. */
    public static String query(Path socket, String command) throws IOException {
        try (SocketChannel ch = SocketChannel.open(StandardProtocolFamily.UNIX)) {
            ch.connect(UnixDomainSocketAddress.of(socket));
            ch.write(ByteBuffer.wrap((command + "\n").getBytes(StandardCharsets.UTF_8)));
            return new String(readAll(ch), StandardCharsets.UTF_8);
        }
    }

    private static byte[] readAll(SocketChannel ch) throws IOException {
        var out = new java.io.ByteArrayOutputStream();
        ByteBuffer buf = ByteBuffer.allocate(4096);
        while (ch.read(buf) >= 0) {
            out.write(buf.array(), 0, buf.position());
            buf.clear();
        }
        return out.toByteArray();
    }

    /** Sockets of all running interfaces in the run directory. */
    public static List<Path> listSockets() throws IOException {
        Path dir = runDir();
        if (!Files.isDirectory(dir)) return List.of();
        try (Stream<Path> s = Files.list(dir)) {
            return s.filter(p -> p.getFileName().toString().endsWith(".sock")).sorted().toList();
        }
    }

    @Override
    public void close() {
        try {
            server.close();
        } catch (IOException ignored) {
        }
        try {
            Files.deleteIfExists(path);
        } catch (IOException ignored) {
        }
    }
}
