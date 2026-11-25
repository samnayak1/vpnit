package vpnit.proto;

/**
 * Sliding-window replay protection (RFC 6479 style, as in WireGuard).
 *
 * <p>UDP may drop and reorder packets, so we can't just require "counter == last + 1". Instead we remember which of
 * the last ~2000 counters we've seen in a ring of bits. A counter is accepted once if it is newer than anything
 * seen, or inside the window and not yet seen. Anything older than the window is rejected.
 *
 * <p>Usage: {@link #canAccept} before decrypting (cheap early drop), {@link #accept} only after the packet
 * authenticated, so forged packets can't move the window.
 *
 * <p>Not thread-safe; the owning {@link Session} synchronises.
 */
public final class ReplayWindow {
    private static final int RING_BITS = 2048;
    private static final int WORDS = RING_BITS / Long.SIZE; // 32, a power of two
    /** One word of the ring is always "the future", so the usable window is a word smaller than the ring. */
    public static final int WINDOW = RING_BITS - Long.SIZE;

    private final long[] ring = new long[WORDS];
    private long highest = 0;

    public boolean canAccept(long counter) {
        if (counter < 0 || counter >= Session.REJECT_AFTER_MESSAGES) return false;
        if (counter > highest) return true;
        if (highest - counter >= WINDOW) return false;
        return (ring[wordIndex(counter)] & bit(counter)) == 0;
    }

    /** Marks the counter as seen. Returns false if it was a replay or too old. */
    public boolean accept(long counter) {
        if (!canAccept(counter)) return false;
        if (counter > highest) {
            // Slide forward: clear the ring words between the old highest and the new one.
            long oldWord = highest >>> 6;
            long newWord = counter >>> 6;
            long toClear = Math.min(newWord - oldWord, WORDS);
            for (long i = 1; i <= toClear; i++) {
                ring[(int) ((oldWord + i) & (WORDS - 1))] = 0;
            }
            highest = counter;
        }
        ring[wordIndex(counter)] |= bit(counter);
        return true;
    }

    private static int wordIndex(long counter) {
        return (int) ((counter >>> 6) & (WORDS - 1));
    }

    private static long bit(long counter) {
        return 1L << (counter & 63);
    }
}
