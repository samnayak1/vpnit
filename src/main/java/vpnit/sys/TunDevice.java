package vpnit.sys;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;

/**
 * A Linux TUN device (layer 3: whole IP packets, no Ethernet header).
 *
 * <p>Threading: one thread may call {@link #read} while another calls {@link #write};
 * each direction has its own native buffer. Calling either from two threads at once is not allowed
 * for {@code read}, and is serialised for {@code write}.
 */
public final class TunDevice implements PacketDevice {
    // <linux/if_tun.h>
    private static final long TUNSETIFF = 0x400454caL;
    private static final short IFF_TUN = 0x0001;
    private static final short IFF_NO_PI = 0x1000;
    // <net/if.h>
    private static final int IFNAMSIZ = 16;
    /** sizeof(struct ifreq) on 64-bit Linux: 16-byte name + 24-byte union. */
    private static final int IFREQ_SIZE = 40;

    // <poll.h>
    private static final short POLLIN = 0x001;
    private static final short POLLERR = 0x008;
    private static final short POLLHUP = 0x010;
    private static final short POLLNVAL = 0x020;
    /** How often a blocked reader re-checks whether the device was closed. */
    private static final int POLL_MILLIS = 250;

    /** Largest possible IP packet. Without GSO offloads, a TUN read never exceeds the interface MTU anyway. */
    public static final int MAX_PACKET = 65535;

    private final int fd;
    private final String name;
    // Arena.ofAuto(): freed by the GC once unreachable. We can't safely close an explicit arena while
    // another thread is blocked inside read() on a segment from it, so auto is the simplest correct choice.
    private final MemorySegment readBuf = Arena.ofAuto().allocate(MAX_PACKET);
    private final MemorySegment writeBuf = Arena.ofAuto().allocate(MAX_PACKET);
    /** struct pollfd { int fd; short events; short revents; } */
    private final MemorySegment pollfd = Arena.ofAuto().allocate(8, 4);
    /** Held while a reader is inside read(); close() waits for it so the fd is never closed under a reader. */
    private final ReentrantLock readLock = new ReentrantLock();
    private volatile boolean closed;

    private TunDevice(int fd, String name) {
        this.fd = fd;
        this.name = name;
    }

    /**
     * Creates (or attaches to a persistent) TUN interface. Needs CAP_NET_ADMIN.
     *
     * @param requestedName e.g. "tun0", or "vpn%d" to let the kernel pick the number.
     */
    public static TunDevice open(String requestedName) throws IOException {
        byte[] nameBytes = requestedName.getBytes(StandardCharsets.US_ASCII);
        if (nameBytes.length >= IFNAMSIZ) {
            throw new IllegalArgumentException("interface name too long (max 15): " + requestedName);
        }
        try (Arena arena = Arena.ofConfined()) {
            int fd;
            try {
                fd = LibC.open(arena.allocateFrom("/dev/net/tun"), LibC.O_RDWR | LibC.O_CLOEXEC);
            } catch (ErrnoException e) {
                throw new IOException("cannot open /dev/net/tun (need root or CAP_NET_ADMIN): " + e.getMessage(), e);
            }

            MemorySegment ifr = arena.allocate(IFREQ_SIZE, 8); // zero-initialised
            MemorySegment.copy(nameBytes, 0, ifr, JAVA_BYTE, 0, nameBytes.length);
            ifr.set(JAVA_SHORT, IFNAMSIZ, (short) (IFF_TUN | IFF_NO_PI));
            try {
                LibC.ioctl(fd, TUNSETIFF, ifr);
            } catch (ErrnoException e) {
                LibC.close(fd);
                throw new IOException("ioctl(TUNSETIFF) failed for " + requestedName + ": " + e.getMessage(), e);
            }
            // The kernel writes the actual name back (matters when the request was a "%d" pattern).
            String actual = ifr.asSlice(0, IFNAMSIZ).getString(0, StandardCharsets.US_ASCII);
            return new TunDevice(fd, actual);
        }
    }

    /**
     * Waits for a packet with poll() in short slices instead of blocking in read(): on Linux, closing a file
     * descriptor does not wake another thread blocked in read() on it, so a plain blocking read would keep the
     * interface alive after close() and a later reconnect would fail with "device busy".
     */
    @Override
    public int read(byte[] dst) throws IOException {
        readLock.lock();
        try {
            pollfd.set(JAVA_INT, 0, fd);
            pollfd.set(JAVA_SHORT, 4, POLLIN);
            while (true) {
                if (closed) throw new IOException("TUN device closed");
                pollfd.set(JAVA_SHORT, 6, (short) 0);
                if (LibC.poll(pollfd, POLL_MILLIS) == 0) continue;
                short revents = pollfd.get(JAVA_SHORT, 6);
                if ((revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) throw new IOException("TUN device error (revents " + revents + ")");
                long n = LibC.read(fd, readBuf, Math.min(readBuf.byteSize(), dst.length));
                if (n == 0) throw new IOException("TUN device closed");
                MemorySegment.copy(readBuf, JAVA_BYTE, 0, dst, 0, (int) n);
                return (int) n;
            }
        } finally {
            readLock.unlock();
        }
    }

    @Override
    public synchronized void write(byte[] src, int offset, int length) throws IOException {
        if (closed) throw new IOException("TUN device closed");
        MemorySegment.copy(src, offset, writeBuf, JAVA_BYTE, 0, length);
        LibC.write(fd, writeBuf, length);
    }

    @Override
    public String name() {
        return name;
    }

    public int fd() {
        return fd;
    }

    /**
     * Closes the device. Waits (briefly) for an in-progress read() to notice and return, and for any write() to
     * finish, so the fd number is never closed under them: it could be reused by the next open() and the old reader
     * would then steal packets from a different device.
     */
    @Override
    public void close() throws IOException {
        if (closed) return;
        closed = true;
        boolean locked = false;
        try {
            locked = readLock.tryLock(2, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        try {
            synchronized (this) { // no write() in progress
                LibC.close(fd);
            }
        } finally {
            if (locked) readLock.unlock();
        }
    }
}
