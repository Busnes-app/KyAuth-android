package org.kysecurity.authenticator.pairing

import org.kysecurity.authenticator.mfa.MfaMessage

/** `host[:port]` of [serverUrl], without a default port. */
internal fun serverName(serverUrl: String) = MfaMessage.origin(serverUrl).substringAfter("://")

/**
 * What pairing with [pairing] does, asked before anything is created. [existing] is this server's
 * stored pairing, and [others] the people who lose this phone by it.
 */
internal fun pairingQuestion(pairing: QrPairing, existing: PairedAccount?, others: List<OtherPerson>): String {
    val server = serverName(pairing.serverUrl)
    val plainId = plainUserId(pairing.userId)
    if (existing == null) {
        val question = "QR code read. Pair this device with $server${plainId?.let { " as user ID $it" }.orEmpty()}?"
        return if (others.isEmpty()) question else "$question ${replacingOthers(others)}"
    }
    val paired = "This phone is already paired with $server as ${accountName(existing.username, existing.userId)}."
    val newId = pairing.userId
    val lead = when {
        newId.isNullOrBlank() || existing.userId.isNullOrBlank() -> "$paired Pairing again replaces that pairing."
        newId == existing.userId -> "$paired This code names the same user ID. Pairing again replaces that pairing."
        // The code is not verified yet: only a plain ID is shown, and never the name it may carry.
        else -> "$paired This code is for ${if (plainId != null) "a different account (user ID $newId)" else "another account"}."
    }
    return if (others.isEmpty()) "$lead Continue?" else "$lead ${replacingOthers(others)}"
}

/** Says who loses this phone as a factor, so that nobody finds out at their next sign-in. */
internal fun replacingOthers(others: List<OtherPerson>): String {
    val names = others.joinToString(" and ") { accountName(it.username, it.userId) }
    val ends = if (others.any { it.userId == null }) {
        "If the code is not for the same person, this phone will no longer approve sign-ins for $names."
    } else {
        "Pairing replaces $names: this phone will no longer approve those sign-ins."
    }
    return "$ends Whoever uses that account needs another factor or a recovery code first. Cancel changes nothing."
}

private fun accountName(username: String?, userId: String?): String {
    val id = plainUserId(userId)
    return if (username != null && id != null) "$username (user ID $id)" else username ?: id?.let { "user ID $it" } ?: "an account"
}

/** [userId] if it is safe to show: an unconfirmed code may carry any text. */
internal fun plainUserId(userId: String?): String? = userId?.takeIf(PLAIN_ID::matches)

private val PLAIN_ID = Regex("[A-Za-z0-9._@:-]{1,64}")
