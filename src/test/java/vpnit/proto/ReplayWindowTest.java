package vpnit.proto;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class ReplayWindowTest {

    @Test
    void acceptsInOrderAndRejectsDuplicates() {
        ReplayWindow w = new ReplayWindow();
        for (long c = 0; c < 5000; c++) {
            assertTrue(w.accept(c), "first time " + c);
            assertFalse(w.accept(c), "duplicate " + c);
        }
    }

    @Test
    void acceptsReorderedWithinWindowOnce() {
        ReplayWindow w = new ReplayWindow();
        assertTrue(w.accept(100));
        assertTrue(w.accept(98));
        assertTrue(w.accept(99));
        assertFalse(w.accept(98));
        assertTrue(w.accept(0));
        assertFalse(w.accept(0));
    }

    @Test
    void rejectsTooOld() {
        ReplayWindow w = new ReplayWindow();
        assertTrue(w.accept(10_000));
        assertFalse(w.canAccept(10_000 - ReplayWindow.WINDOW), "exactly one window behind");
        assertTrue(w.canAccept(10_000 - ReplayWindow.WINDOW + 1), "just inside the window");
    }

    @Test
    void bigJumpClearsOldBits() {
        ReplayWindow w = new ReplayWindow();
        for (long c = 0; c < 2048; c++) assertTrue(w.accept(c));
        // Jump far ahead: everything in the ring must be cleared, otherwise counters near the new
        // position would wrongly look like replays (the ring is indexed modulo its size).
        long far = 1_000_000;
        assertTrue(w.accept(far));
        for (long c = far - 1; c > far - 100; c--) assertTrue(w.accept(c), "fresh counter " + c);
    }

    @Test
    void rejectsNegativeAndExhaustedCounters() {
        ReplayWindow w = new ReplayWindow();
        assertFalse(w.accept(-1));
        assertFalse(w.accept(Session.REJECT_AFTER_MESSAGES));
    }
}
