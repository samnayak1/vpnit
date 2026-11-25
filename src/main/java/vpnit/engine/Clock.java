package vpnit.engine;

import java.time.Instant;

/** Time source, injectable so tests can fast-forward through rekey/expiry timers. */
public interface Clock {
    /** Monotonic nanoseconds, for measuring intervals. */
    long nanos();

    /** Wall-clock nanoseconds since the epoch, for handshake timestamps (must survive restarts). */
    long wallNanos();

    Clock SYSTEM = new Clock() {
        @Override
        public long nanos() {
            return System.nanoTime();
        }

        @Override
        public long wallNanos() {
            Instant now = Instant.now();
            return now.getEpochSecond() * 1_000_000_000L + now.getNano();
        }
    };
}
