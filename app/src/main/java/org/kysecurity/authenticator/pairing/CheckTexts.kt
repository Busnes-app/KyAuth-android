package org.kysecurity.authenticator.pairing

import androidx.annotation.StringRes
import org.kysecurity.authenticator.R
import org.kysecurity.authenticator.pairing.PairingCheck.Outcome

/** Title and message after a check that confirmed nothing; null when there is nothing to say. */
fun Outcome.notice(): Pair<String, Int>? = when (this) {
    is Outcome.Confirmed, Outcome.Cancelled -> null
    // Never "not paired" while a pending key is kept: the server may hold it under a new device ID.
    is Outcome.NotPaired -> when {
        kept -> "Not confirmed yet" to R.string.check_not_paired_kept
        otherStays -> "New pairing removed" to R.string.check_not_paired_other
        else -> "Not paired" to R.string.check_not_paired
    }
    Outcome.ClockWrong -> "Not confirmed yet" to R.string.check_clock_wrong
    Outcome.KeyGone -> "Not confirmed yet" to R.string.check_key_gone
    Outcome.Unclear -> "Not confirmed yet" to R.string.check_unclear
}

/**
 * The question before a stored pairing and its pending ones go without telling the server. Only a
 * server that refused every key confirmed neither; after anything else the old one may still work too.
 */
@StringRes
fun Outcome.unpairQuestion(): Int = if (this is Outcome.NotPaired) R.string.unpair_refused else R.string.unpair_unclear
