package org.kysecurity.authenticator.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PinFailurePolicyTest {
    private fun failed(times: Int, at: BootTime) =
        (1..times).fold(PinFailureState()) { state, _ -> PinFailurePolicy.registerFailure(state, at) }

    @Test fun `fifth failed PIN requires wipe`() {
        val state = failed(5, BootTime(3, 1_000))
        assertTrue(PinFailurePolicy.mustWipe(state))
        assertFalse(PinFailurePolicy.mayTry(state, BootTime(3, 99_999)))
    }

    @Test fun `each wrong PIN has its waiting time`() {
        for ((attempts, wait) in mapOf(0 to 0L, 1 to 0L, 2 to 5L, 3 to 30L, 4 to 300L)) {
            val state = failed(attempts, BootTime(3, 1_000))
            assertEquals(wait, PinFailurePolicy.secondsUntilRetry(state, BootTime(3, 1_000)))
            assertTrue(PinFailurePolicy.mayTry(state, BootTime(3, 1_000 + wait)))
            if (wait > 0) assertFalse(PinFailurePolicy.mayTry(state, BootTime(3, 1_000 + wait - 1)))
        }
    }

    @Test fun `after a restart the waiting time counts from the start of the phone`() {
        val state = failed(4, BootTime(3, 50_000))
        assertEquals(290, PinFailurePolicy.secondsUntilRetry(state, BootTime(4, 10)))
        // Also when the phone has already been on for longer than before.
        assertEquals(0, PinFailurePolicy.secondsUntilRetry(state, BootTime(4, 50_010)))
        // A phone that does not count its restarts: never longer than the waiting time itself.
        assertEquals(290, PinFailurePolicy.secondsUntilRetry(state, BootTime(3, 10)))
    }

    @Test fun `a count from an older version still waits`() {
        assertEquals(20, PinFailurePolicy.secondsUntilRetry(PinFailureState(3), BootTime(3, 10)))
        assertTrue(PinFailurePolicy.mayTry(PinFailureState(3), BootTime(3, 30)))
    }
}
