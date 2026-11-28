package vpnit.sys;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

/**
 * Thin FFM bindings to the handful of libc functions we need.
 *
 * <p>Every call captures {@code errno}. The JVM can run code between a native call returning
 * and Java reading errno (GC, JIT, other native calls), so a plain "call errno afterwards"
 * gives garbage. {@link Linker.Option#captureCallState} saves errno into a segment
 * immediately after the call, before the JVM can touch it.
 */
public final class LibC {
    private LibC() {}

    // <fcntl.h>
    public static final int O_RDWR = 2;
    public static final int O_CLOEXEC = 0x80000;
    // <errno.h>
    public static final int EINTR = 4;
    public static final int EAGAIN = 11;

    private static final Linker LINKER = Linker.nativeLinker();
    private static final SymbolLookup LIBC = LINKER.defaultLookup();

    /** Layout of the per-call "captured state" struct; we only read its errno field. */
    private static final StructLayout CAPTURE_LAYOUT = Linker.Option.captureStateLayout();
    private static final VarHandle ERRNO =
            CAPTURE_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("errno"));
    private static final Linker.Option CAPTURE_ERRNO = Linker.Option.captureCallState("errno");

    /** One capture segment per thread, so concurrent calls never overwrite each other's errno. */
    private static final ThreadLocal<MemorySegment> CAPTURE =
            ThreadLocal.withInitial(() -> Arena.ofAuto().allocate(CAPTURE_LAYOUT));

    // int open(const char *path, int flags, ...);
    private static final MethodHandle OPEN = downcall("open",
            FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT), CAPTURE_ERRNO);
    // int ioctl(int fd, unsigned long request, ...);   variadic from argument index 2
    private static final MethodHandle IOCTL = downcall("ioctl",
            FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_LONG, ADDRESS),
            CAPTURE_ERRNO, Linker.Option.firstVariadicArg(2));
    // ssize_t read(int fd, void *buf, size_t count);
    private static final MethodHandle READ = downcall("read",
            FunctionDescriptor.of(JAVA_LONG, JAVA_INT, ADDRESS, JAVA_LONG), CAPTURE_ERRNO);
    // ssize_t write(int fd, const void *buf, size_t count);
    private static final MethodHandle WRITE = downcall("write",
            FunctionDescriptor.of(JAVA_LONG, JAVA_INT, ADDRESS, JAVA_LONG), CAPTURE_ERRNO);
    // int close(int fd);
    private static final MethodHandle CLOSE = downcall("close",
            FunctionDescriptor.of(JAVA_INT, JAVA_INT), CAPTURE_ERRNO);
    // int poll(struct pollfd *fds, nfds_t nfds, int timeout);
    private static final MethodHandle POLL = downcall("poll",
            FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_LONG, JAVA_INT), CAPTURE_ERRNO);
    // char *strerror(int errnum);   (no errno capture needed)
    private static final MethodHandle STRERROR = downcall("strerror",
            FunctionDescriptor.of(ADDRESS, JAVA_INT));

    private static MethodHandle downcall(String name, FunctionDescriptor fd, Linker.Option... opts) {
        MemorySegment symbol = LIBC.find(name)
                .orElseThrow(() -> new UnsatisfiedLinkError("libc symbol not found: " + name));
        return LINKER.downcallHandle(symbol, fd, opts);
    }

    private static int errno(MemorySegment capture) {
        // Since JDK 22, layout-derived VarHandles take an extra base offset coordinate.
        return (int) ERRNO.get(capture, 0L);
    }

    public static int open(MemorySegment path, int flags) throws ErrnoException {
        MemorySegment cap = CAPTURE.get();
        int rc;
        try {
            rc = (int) OPEN.invokeExact(cap, path, flags);
        } catch (Throwable t) {
            throw rethrow(t);
        }
        if (rc < 0) throw new ErrnoException("open", errno(cap));
        return rc;
    }

    public static int ioctl(int fd, long request, MemorySegment arg) throws ErrnoException {
        MemorySegment cap = CAPTURE.get();
        int rc;
        try {
            rc = (int) IOCTL.invokeExact(cap, fd, request, arg);
        } catch (Throwable t) {
            throw rethrow(t);
        }
        if (rc < 0) throw new ErrnoException("ioctl", errno(cap));
        return rc;
    }

    /** Blocking read; retries on EINTR. Returns bytes read (0 = EOF). */
    public static long read(int fd, MemorySegment buf, long count) throws ErrnoException {
        MemorySegment cap = CAPTURE.get();
        while (true) {
            long n;
            try {
                n = (long) READ.invokeExact(cap, fd, buf, count);
            } catch (Throwable t) {
                throw rethrow(t);
            }
            if (n >= 0) return n;
            int e = errno(cap);
            if (e != EINTR) throw new ErrnoException("read", e);
        }
    }

    /** Write; retries on EINTR. A TUN write is all-or-nothing (one packet per call). */
    public static long write(int fd, MemorySegment buf, long count) throws ErrnoException {
        MemorySegment cap = CAPTURE.get();
        while (true) {
            long n;
            try {
                n = (long) WRITE.invokeExact(cap, fd, buf, count);
            } catch (Throwable t) {
                throw rethrow(t);
            }
            if (n >= 0) return n;
            int e = errno(cap);
            if (e != EINTR) throw new ErrnoException("write", e);
        }
    }

    public static void close(int fd) throws ErrnoException {
        MemorySegment cap = CAPTURE.get();
        int rc;
        try {
            rc = (int) CLOSE.invokeExact(cap, fd);
        } catch (Throwable t) {
            throw rethrow(t);
        }
        if (rc < 0) throw new ErrnoException("close", errno(cap));
    }

    /**
     * poll() on one struct pollfd (8 bytes: int fd, short events, short revents). Returns the number of ready
     * descriptors (0 on timeout); EINTR is reported as 0 so callers simply loop.
     */
    public static int poll(MemorySegment pollfd, int timeoutMillis) throws ErrnoException {
        MemorySegment cap = CAPTURE.get();
        int rc;
        try {
            rc = (int) POLL.invokeExact(cap, pollfd, 1L, timeoutMillis);
        } catch (Throwable t) {
            throw rethrow(t);
        }
        if (rc < 0) {
            int e = errno(cap);
            if (e == EINTR) return 0;
            throw new ErrnoException("poll", e);
        }
        return rc;
    }

    public static String strerror(int errnum) {
        try {
            MemorySegment p = (MemorySegment) STRERROR.invokeExact(errnum);
            // The returned pointer has size 0 (FFM doesn't know how long the C string is);
            // reinterpret it to a bounded size before reading the NUL-terminated string.
            return p.reinterpret(256).getString(0);
        } catch (Throwable t) {
            return "errno " + errnum;
        }
    }

    private static RuntimeException rethrow(Throwable t) {
        if (t instanceof RuntimeException re) return re;
        if (t instanceof Error e) throw e;
        return new IllegalStateException("native call failed", t);
    }
}
