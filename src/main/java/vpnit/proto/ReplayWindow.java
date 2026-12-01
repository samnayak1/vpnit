package vpnit.proto;

/**
 * Sliding-window replay protection (RFC 6479 style, as in WireGuard).

 */
public final class ReplayWindow {
    private static final int RING_BITS = 2048;
    private static final int WORDS = RING_BITS / Long.SIZE; // 32, a power of two
    /** One word of the ring is always "the future", so the usable window is a word smaller than the ring. */
    public static final int WINDOW = RING_BITS - Long.SIZE;

    private final long[] ring = new long[WORDS];

    //The highest counter ever seen.
    private long highest = 0;

    public boolean canAccept(long counter) {
        if (counter < 0 || counter >= Session.REJECT_AFTER_MESSAGES) return false;

        //Which counters near that highest value have already been received.
        if (counter > highest) return true;
        if (highest - counter >= WINDOW) return false;
        return (ring[wordIndex(counter)] & bit(counter)) == 0;
    }

    /** Marks the counter as seen. Returns false if it was a replay or too old. */
    public boolean accept(long counter) {
        if (!canAccept(counter)) return false;
        if (counter > highest) {
            // Slide forward: clear the ring words between the old highest and the new one.
            //Why divide by 64? each bitmap word stores 64 counters
            /*
            Counter 0-63     -> word 0
            Counter 64-127   -> word 1
            Counter 128-191  -> word 2
            
            */
            long oldWord = highest >>> 6;
            long newWord = counter >>> 6;
            long toClear = Math.min(newWord - oldWord, WORDS);
            //Clearing old words
            for (long i = 1; i <= toClear; i++) {
                ring[(int) ((oldWord + i) & (WORDS - 1))] = 0;
            }
            highest = counter;
        }
        ring[wordIndex(counter)] |= bit(counter);
        return true;
    }
//(counter / 64) % 32
    private static int wordIndex(long counter) {
        return (int) ((counter >>> 6) & (WORDS - 1));
    }

    private static long bit(long counter) {
        return 1L << (counter & 63);
    }
}
