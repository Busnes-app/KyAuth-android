package org.kysecurity.authenticator.pairing

import org.kysecurity.authenticator.mfa.MfaMessage

/** `host[:port]` of [serverUrl], without a default port. */
internal fun serverName(serverUrl: String) = MfaMessage.origin(serverUrl).substringAfter("://")

/** What pairing with [pairing] does, asked before anything is created. [existing] is this server's stored pairing. */
internal fun pairingQuestion(pairing: QrPairing, existing: PairedAccount?): String {
    val server = serverName(pairing.serverUrl)
    val plainId = pairing.userId?.takeIf(PLAIN_ID::matches)
    if (existing == null) return "QR code read. Pair this device with $server${plainId?.let { " as user ID $it" }.orEmpty()}?"
    val oldId = existing.userId?.takeIf(PLAIN_ID::matches)
    val old = existing.username ?: oldId ?: "an account"
    val named = if (existing.username != null && oldId != null) "$old (user ID $oldId)" else old
    val paired = "This phone is already paired with $server as $named."
    val newId = pairing.userId
    if (newId.isNullOrBlank() || existing.userId.isNullOrBlank()) return "$paired Pairing again replaces that pairing. Continue?"
    if (newId == existing.userId) return "$paired This code names the same user ID. Pairing again replaces that pairing. Continue?"
    // The code is not verified yet: only a plain ID is shown, and never the name it may carry.
    val new = if (plainId != null) "a different account (user ID $newId)" else "another account"
    return "$paired This code is for $new. Pairing replaces $old: this phone will no longer approve sign-ins for that account. Continue?"
}

private val PLAIN_ID = Regex("[A-Za-z0-9._@:-]{1,64}")
