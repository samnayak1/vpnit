package vpnit.sys;

import java.io.IOException;

/**
 * Something that produces and consumes raw IP packets: a real TUN device in production,
 * an in-memory fake in tests (which lets the whole VPN engine be tested without root).
 */
public interface PacketDevice extends AutoCloseable {

    /** Blocks until one IP packet is available, copies it into {@code dst}, returns its length. */
    int read(byte[] dst) throws IOException;

    /** Hands one IP packet to the operating system. */
    void write(byte[] src, int offset, int length) throws IOException;

    String name();

    @Override
    void close() throws IOException;
}
