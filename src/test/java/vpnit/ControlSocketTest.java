package vpnit;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.ServerSocketChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

import static org.junit.jupiter.api.Assertions.*;

class ControlSocketTest {

    @Test
    void serverAnswersStatusQueries(@TempDir Path dir) throws Exception {
        // runDir() reads VPNIT_RUN_DIR, which a test can't set; bind the same way start() does, in a temp dir.
        Path sock = dir.resolve("vpnit0.sock");
        try (ServerSocketChannel server = ServerSocketChannel.open(StandardProtocolFamily.UNIX)) {
            server.bind(UnixDomainSocketAddress.of(sock));
            Thread.ofPlatform().daemon(true).start(() -> {
                try (var c = server.accept()) {
                    c.read(java.nio.ByteBuffer.allocate(64));
                    c.write(java.nio.ByteBuffer.wrap("interface: vpnit0\n".getBytes()));
                } catch (Exception ignored) {
                }
            });
            assertEquals("interface: vpnit0\n", ControlSocket.query(sock, "status"));
        }
    }

    @Test
    void startCreatesOwnerOnlySocket() throws Exception {
        Path dir = ControlSocket.runDir();
        if (!Files.isWritable(dir.getParent() == null ? dir : dir.getParent()) && !Files.isWritable(dir)) {
            return; // e.g. /run/vpnit as non-root: covered by the namespace test instead
        }
        try (ControlSocket _ = ControlSocket.start("vpnit-test", cmd -> cmd.equals("status") ? "ok\n" : "error: unknown\n")) { // only needs to stay open
            Path sock = dir.resolve("vpnit-test.sock");
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(sock)));
            assertEquals("ok\n", ControlSocket.query(sock, "status"));
            assertTrue(ControlSocket.query(sock, "bogus").startsWith("error"));
        }
    }
}
