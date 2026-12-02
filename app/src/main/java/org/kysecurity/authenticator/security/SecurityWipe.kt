package org.kysecurity.authenticator.security

import android.app.NotificationManager
import android.content.Context
import org.kysecurity.authenticator.pairing.ChannelPush
import org.kysecurity.authenticator.pairing.PairedAccount
import org.kysecurity.authenticator.pairing.PairingStore
import org.kysecurity.authenticator.pairing.PushStore
import org.kysecurity.authenticator.pairing.UnifiedPushRegistrar
import java.security.KeyStore

object SecurityWipe {
    fun wipe(context: Context) {
        clearPush(context)
        // 1. Wipe PairingStore
        runCatching { org.kysecurity.authenticator.signon.KyIdentityAccount.remove(context) }
        runCatching { PairingStore(context).clear() }
        // Prefs files: current, then legacy ones (removed passkey, encrypted, KyPasswords session).
        PREFS_FILES.forEach { runCatching { context.deleteSharedPreferences(it) } }

        // 2. Wipe AppLock SharedPreferences
        runCatching {
            context.getSharedPreferences("app_lock", Context.MODE_PRIVATE)
                .edit()
                .clear()
                .commit()
        }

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

    internal val PREFS_FILES = listOf(
        "pairing_store", "identity_passkey_store", "pairing", "identity_passkey",
        "kypasswords_pairing",
    )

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
        runCatching { context.deleteSharedPreferences("push") }
        // Cleared, not deleted: deleting drops the cached prefs a window observes, and later requests would not show.
        runCatching { context.getSharedPreferences("mfa_push_challenge", Context.MODE_PRIVATE).edit().clear().commit() }
        runCatching { context.getSystemService(NotificationManager::class.java).cancelAll() }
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
