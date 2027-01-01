package org.kysecurity.authenticator.signon

import android.accounts.Account
import android.accounts.AccountManager
import android.content.Context
import android.os.Bundle
import org.kysecurity.authenticator.mfa.MfaMessage
import org.kysecurity.authenticator.pairing.PairedAccount

/** The system accounts KyAuth publishes: one per pairing that may sign in to suite apps. */
object KyIdentityAccount {
    const val TYPE = "org.kysecurity.identity"
    const val KEY_SERVER_URL = "server_url"
    const val KEY_USER_ID = "user_id"
    const val KEY_DEVICE_ID = "device_id"

    /**
     * `user@host[:port]`, or null for a pairing with no account. One pairing per server makes names
     * unique, so a name alone identifies its pairing: user data is never needed to find it.
     */
    fun name(paired: PairedAccount): String? {
        val userId = paired.userId?.takeIf { it.isNotBlank() } ?: return null
        val who = paired.username?.takeIf { it.isNotBlank() } ?: userId
        return "$who@${MfaMessage.origin(paired.serverUrl).substringAfter("://")}"
    }

    /** The pairing the account named [accountName] stands for, or null when none does. */
    fun pairing(pairings: List<PairedAccount>, accountName: String?): PairedAccount? =
        accountName?.let { pairings.firstOrNull { p -> runCatching { name(p) }.getOrNull() == it } }

    /** [paired]'s system account, if it exists. */
    fun of(context: Context, paired: PairedAccount): Account? {
        val name = runCatching { name(paired) }.getOrNull() ?: return null
        return AccountManager.get(context).getAccountsByType(TYPE).firstOrNull { it.name == name }
    }

    /**
     * Grants visibility only to packages whose installed signing certificates verify, and sets
     * [AccountManager.VISIBILITY_NOT_VISIBLE] for all others (including unoccupied package names,
     * so a later unrelated-signed install cannot enumerate paired account names). Calling
     * [refreshVisibility] from `MainActivity.onResume` updates existing accounts once a trusted
     * consumer is installed or updated.
     */
    internal fun visibilityFor(
        packages: Collection<String>,
        isTrusted: (String) -> Boolean,
    ): Map<String, Int> = packages.associateWith { pkg ->
        if (isTrusted(pkg)) AccountManager.VISIBILITY_VISIBLE else AccountManager.VISIBILITY_NOT_VISIBLE
    }

    /** Makes the system accounts match [pairings]: one for each that can sign on. False if the system refused one. */
    fun sync(context: Context, pairings: List<PairedAccount>): Boolean {
        val am = AccountManager.get(context)
        val wanted = pairings.filter { it.canSignOn }.mapNotNull { p -> runCatching { name(p) }.getOrNull()?.let { Account(it, TYPE) to p } }.toMap()
        val existing = am.getAccountsByType(TYPE)
        existing.filter { it !in wanted }.forEach { am.removeAccountExplicitly(it) }
        val visibility = visibilityFor(TrustedConsumers.PINS.keys) { pkg -> TrustedConsumers.isTrustedPackage(context, pkg) }
        return wanted.map { (account, paired) ->
            if (account !in existing) {
                val data = Bundle().apply {
                    putString(KEY_SERVER_URL, paired.serverUrl)
                    putString(KEY_USER_ID, paired.userId)
                    putString(KEY_DEVICE_ID, paired.deviceId)
                }
                return@map runCatching { am.addAccountExplicitly(account, null, data, visibility) }.getOrDefault(false)
            }
            am.setUserData(account, KEY_SERVER_URL, paired.serverUrl)
            am.setUserData(account, KEY_USER_ID, paired.userId)
            am.setUserData(account, KEY_DEVICE_ID, paired.deviceId)
            visibility.forEach { (pkg, v) -> am.setAccountVisibility(account, pkg, v) }
            true
        }.all { it }
    }

    /** Re-evaluates visibility on existing system accounts without adding or removing any account. */
    fun refreshVisibility(context: Context) {
        val am = AccountManager.get(context)
        val existing = am.getAccountsByType(TYPE)
        if (existing.isEmpty()) return
        val visibility = visibilityFor(TrustedConsumers.PINS.keys) { pkg -> TrustedConsumers.isTrustedPackage(context, pkg) }
        existing.forEach { account ->
            visibility.forEach { (pkg, v) -> am.setAccountVisibility(account, pkg, v) }
        }
    }

    fun remove(context: Context) { sync(context, emptyList()) }
}
