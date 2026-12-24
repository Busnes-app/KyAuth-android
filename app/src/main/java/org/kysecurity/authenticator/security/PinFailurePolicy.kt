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

    /** How long the phone was off is unknown, so after a restart the waiting time counts from the start of the phone. */
    fun secondsUntilRetry(state: PinFailureState, now: BootTime): Long {
        val delay = delaySeconds(state.failedAttempts)
        val since = state.lastFailure?.takeIf { it.bootCount == now.bootCount && it.elapsedSeconds <= now.elapsedSeconds }
        return (delay - (now.elapsedSeconds - (since?.elapsedSeconds ?: 0))).coerceAtLeast(0)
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
