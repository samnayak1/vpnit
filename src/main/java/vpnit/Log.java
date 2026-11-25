package vpnit;

import java.time.LocalTime;
import java.time.format.DateTimeFormatter;

/** Minimal stderr logger. Debug output is enabled with {@code -v} or {@code VPNIT_DEBUG=1}. */
public final class Log {
    private Log() {}

    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss.SSS");
    private static volatile boolean debug = "1".equals(System.getenv("VPNIT_DEBUG"));

    public static void setDebug(boolean on) {
        debug = on;
    }

    public static boolean isDebug() {
        return debug;
    }

    public static void info(String fmt, Object... args) {
        print("INFO ", fmt, args);
    }

    public static void warn(String fmt, Object... args) {
        print("WARN ", fmt, args);
    }

    public static void debug(String fmt, Object... args) {
        if (debug) print("DEBUG", fmt, args);
    }

    private static void print(String level, String fmt, Object... args) {
        String msg = args.length == 0 ? fmt : String.format(fmt, args);
        System.err.println(LocalTime.now().format(TIME) + " " + level + " [" + Thread.currentThread().getName() + "] " + msg);
    }
}
