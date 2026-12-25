package org.kysecurity.authenticator.security

import android.app.NotificationManager
import android.content.Context
import org.kysecurity.authenticator.mfa.MfaPushChallengeStore
import org.kysecurity.authenticator.pairing.ChannelPush
import org.kysecurity.authenticator.pairing.PairedAccount
import org.kysecurity.authenticator.pairing.PairingStore
import org.kysecurity.authenticator.pairing.PushStore
import org.kysecurity.authenticator.pairing.UnifiedPushRegistrar
import java.security.KeyStore

object SecurityWipe {
    fun wipe(context: Context) {
        clearPush(context)
        // 1. Wipe PairingStore and retired legacy prefs
        runCatching { org.kysecurity.authenticator.signon.KyIdentityAccount.remove(context) }
        // Cleared, not deleted: deleting evicts Android's SharedPreferences cache entry while an
        // open activity still holds the old instance, splitting later writes from fresh readers.
        clearPrefs(context, "pairing_store")
        // Retired legacy prefs files only (removed passkey, encrypted, KyPasswords session).
        PREFS_FILES.forEach { runCatching { context.deleteSharedPreferences(it) } }

        // 2. Wipe AppLock SharedPreferences (cleared in place to keep Android's prefs cache intact).
        clearPrefs(context, "app_lock")

        // 3. Wipe all app files (including the TOTP vault)
        runCatching {
            context.filesDir.listFiles()?.forEach { file ->
                file.deleteRecursively()
            }
        }

        // 4. Wipe cached files
        runCatching {
            context.cacheDir.listFiles()?.forEach { file ->
                file.deleteRecursively()
            }
        }

        // 5. Delete Keystore signing keys (every pairing's, by prefix) and peppers
        runCatching {
            val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            keyStore.deleteEntry(ANDROIDX_MASTER_KEY)
            val aliases = keyStore.aliases()
            while (aliases.hasMoreElements()) {
                val alias = aliases.nextElement()
                if (isAppAlias(alias)) {
                    keyStore.deleteEntry(alias)
                }
            }
        }

        // 6. Reset in-memory state
        AppLockManager.onWipe()
    }

    private const val ANDROIDX_MASTER_KEY = "_androidx_security_master_key_"

    /** Retired legacy prefs files only: live prefs files must be cleared in place, never deleted. */
    internal val PREFS_FILES = listOf(
        "identity_passkey_store", "pairing", "identity_passkey", "kypasswords_pairing",
    )

    private fun clearPrefs(context: Context, name: String) {
        runCatching {
            context.getSharedPreferences(name, Context.MODE_PRIVATE)
                .edit()
                .clear()
                .commit()
        }
    }

    /**
     * Push delivery state, for wipe and unpair. The connector's unregister deletes each instance's
     * registration and WebPush keys (one instance per pairing id, plus `default`, the first one an
     * unpaired phone registers), and its distributor once no instance is left. Its database
     * is not deleted by file: the connector holds it open as a process-wide singleton, and later
     * registrations would write to the unlinked file and lose their keys at the next start.
     */
    fun clearPush(context: Context) {
        val instances = runCatching { PairingStore(context).accounts().map { it.id } + PushStore(context).ids() }.getOrDefault(emptyList())
        (instances + PairedAccount.LEGACY_ID).toSet().forEach { runCatching { UnifiedPushRegistrar.unregister(context, it) } }
        ChannelPush.forget()
        // Cleared, not deleted: deleting evicts Android's SharedPreferences cache entry, dropping
        // observers and splitting any live holder from fresh readers in this process.
        clearPrefs(context, "push")
        clearPrefs(context, "mfa_push_challenge")
        runCatching { context.getSystemService(NotificationManager::class.java).cancelAll() }
    }

    /**
     * Ends what removed pairings left behind, once each is gone from [PairingStore]: also one the app was
     * stopped in, at the next start. Their keys are deleted by `PairingAttempt.cleanUp`.
     */
    fun finishRemovals(context: Context) = PairingStore(context).finishRemovals { id ->
        val pairings = PairingStore(context).accounts()
        if (pairings.none { it.id == id }) PushStore(context).forgetRegistration(id)
        forgetUnused(context, id)
        runCatching { org.kysecurity.authenticator.signon.KyIdentityAccount.sync(context, pairings) }
    }

    /** Ends what pairing [id] leaves behind once nothing, stored or pending, uses it: its request, UnifiedPush instance and push state. */
    private fun forgetUnused(context: Context, id: String) {
        val store = PairingStore(context)
        if (store.accounts().any { it.id == id } || store.pending(id).isNotEmpty()) return
        runCatching { UnifiedPushRegistrar.unregister(context, id) }
        MfaPushChallengeStore(context).clear(id)
        PushStore(context).forget(id) // throws if it stays stored, so that the next start tries again
        if (store.accounts().isEmpty() && store.pending().isEmpty()) clearPush(context)
    }

    /**
     * Binds [id]'s push credentials to [serverUrl] before a pairing attempt sends them. Credentials
     * another server may already hold are retired first (instance unregistered, push state cleared),
     * so this server gets a fresh endpoint and keys. Retired before staging: an attempt that dies in
     * between retires them again next time.
     */
    fun stagePairing(context: Context, id: String, serverUrl: String) {
        val store = PairingStore(context)
        if (store.stagedElsewhere(id, serverUrl)) {
            runCatching { UnifiedPushRegistrar.unregister(context, id) }
            PushStore(context).forget(id)
        }
        store.stage(id, serverUrl)
    }

    /**
     * KyAuth's own AndroidKeyStore entries, matched without pinning a separator: the aliases in use
     * are a mix of `kyauth_`, `kysignon-`, and `kyidentity-`, and requiring one spelling silently left
     * `DeviceSigningKey`'s keys behind. androidx's master key is deleted by name in step 5;
     * older builds used it for encrypted prefs.
     */
    internal fun isAppAlias(alias: String): Boolean =
        alias.startsWith("kyauth") || alias.startsWith("kysignon") || alias.startsWith("kyidentity")
}
