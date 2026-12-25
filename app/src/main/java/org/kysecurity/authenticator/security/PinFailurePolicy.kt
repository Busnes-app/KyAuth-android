package org.kysecurity.authenticator.security

import android.content.Context
import android.os.SystemClock
import android.provider.Settings

/** Time since this start of the phone. Unlike the date and time, nobody can set it. */
data class BootTime(val bootCount: Int, val elapsedSeconds: Long) {
    companion object {
        fun now(context: Context) = BootTime(
            Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, 0),
            SystemClock.elapsedRealtime() / 1000,
        )
    }
}

/** [lastFailure] is null for a count an older version stored, which knew only the date and time. */
data class PinFailureState(val failedAttempts: Int = 0, val lastFailure: BootTime? = null) {
    init { require(failedAttempts >= 0) }
}

object PinFailurePolicy {
    const val WIPE_AFTER_ATTEMPTS = 5

    fun registerFailure(state: PinFailureState, now: BootTime): PinFailureState =
        PinFailureState(state.failedAttempts + 1, now)

    fun mayTry(state: PinFailureState, now: BootTime): Boolean =
        state.failedAttempts < WIPE_AFTER_ATTEMPTS && secondsUntilRetry(state, now) == 0L

    /**
     * [state] with its waiting time in the terms of this start of the phone. How long the phone was off is
     * unknown, so after a restart it counts from the start; for a count of an older version it starts now.
     * Store the result: a phone that does not count its restarts would otherwise reach the old time and wait again.
     */
    fun current(state: PinFailureState, now: BootTime): PinFailureState {
        val last = state.lastFailure
        return when {
            state.failedAttempts == 0 -> state
            last == null -> state.copy(lastFailure = now)
            last.bootCount != now.bootCount || last.elapsedSeconds > now.elapsedSeconds -> state.copy(lastFailure = BootTime(now.bootCount, 0))
            else -> state
        }
    }

    fun secondsUntilRetry(state: PinFailureState, now: BootTime): Long {
        val since = current(state, now).lastFailure ?: return 0
        return (delaySeconds(state.failedAttempts) - (now.elapsedSeconds - since.elapsedSeconds)).coerceAtLeast(0)
    }

    fun attemptsRemaining(state: PinFailureState): Int =
        (WIPE_AFTER_ATTEMPTS - state.failedAttempts).coerceAtLeast(0)

    fun mustWipe(state: PinFailureState): Boolean = state.failedAttempts >= WIPE_AFTER_ATTEMPTS

    private fun delaySeconds(attempt: Int): Long = when (attempt) {
        2 -> 5
        3 -> 30
        4 -> 300
        else -> 0
    }
}
