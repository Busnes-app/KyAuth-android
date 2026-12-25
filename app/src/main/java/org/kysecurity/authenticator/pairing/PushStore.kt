package org.kysecurity.authenticator.pairing

import android.content.Context
import android.content.SharedPreferences
import org.kysecurity.authenticator.BuildConfig
import org.kysecurity.authenticator.pairing.PushCredential.Companion.FCM
import org.kysecurity.authenticator.pairing.PushCredential.Companion.UNIFIED_PUSH
import org.kysecurity.authenticator.security.PushKeyWrap

/**
 * Push delivery state (prefs "push"). The transport and the FCM token are the app's; everything else
 * is per pairing id, under keys `{id}/...`: the UnifiedPush endpoint and broken reason of the
 * connector instance named by that id, the registered credential (only what KyIdentity acknowledged
 * with a 2xx), the refresh-pending flag and the FCM push keys.
 */
class PushStore internal constructor(
    private val prefsProvider: () -> SharedPreferences,
    private val pairings: PairingStore,
    private val seal: (ByteArray) -> String = PushKeyWrap::seal,
    private val open: (String) -> ByteArray = PushKeyWrap::open,
) {
    constructor(context: Context) : this(provider(context), PairingStore(context))

    // Resolved on each use so a holder can never outlive Android's SharedPreferences cache entry.
    private val preferences: SharedPreferences get() = prefsProvider()

    init {
        synchronized(LOCK) {
            migrate(pairings)
            adoptStaged()
        }
    }

    var transport: String
        get() = if (!BuildConfig.HAS_FCM) UNIFIED_PUSH else preferences.getString("transport", null) ?: FCM
        set(value) {
            require(value == UNIFIED_PUSH || (value == FCM && BuildConfig.HAS_FCM)) { "Transport unavailable in this build" }
            preferences.edit().putString("transport", value)
                .apply { preferences.all.keys.filter { it.endsWith("/broken") }.forEach { remove(it) } }
                .apply()
        }

    /** Pairing ids with any stored state, so a wipe can unregister their UnifiedPush instances. */
    fun ids(): Set<String> = preferences.all.keys.mapNotNull { it.substringBefore('/', "").ifEmpty { null } }.toSet()

    /** The distributor's latest endpoint for [id]'s instance, or null when there is none or delivery broke since. */
    fun unifiedPushCredential(id: String): PushCredential? =
        if (broken(id) != null) null else preferences.credential("$id/up")

    fun registered(id: String): PushCredential? = preferences.credential("$id/registered")

    fun refreshPending(id: String): Boolean = preferences.getBoolean("$id/refresh_pending", false)

    fun broken(id: String): String? = preferences.getString("$id/broken", null)

    /** [id]'s FCM push keys, or null for a pairing made before KyAuth sent them. */
    fun fcmKeys(id: String): PushKeys? = openKeys("$id/fcm_keys")

    private fun openKeys(key: String): PushKeys? = preferences.getString(key, null)
        ?.let { sealed -> runCatching { PushKeys.decode(String(open(sealed), Charsets.UTF_8)) }.getOrNull() }

    /** Fresh FCM keys for a pairing: no other pairing's, and no earlier pairing's, open its pushes. */
    fun newFcmKeys(id: String): PushKeys = synchronized(LOCK) {
        PushKeys.generate().also { keys ->
            preferences.edit().putString("$id/fcm_keys", sealed(keys)).commit()
        }
    }

    private fun sealed(keys: PushKeys) = seal(keys.encode().toByteArray(Charsets.UTF_8))

    /**
     * Fresh FCM keys for the pairing under way with device key [keyId], and [credential] as its server
     * is to hold it. Kept beside [id]'s current ones, which open its pushes until [adoptStaged], and
     * beside those of earlier attempts still pending.
     */
    fun stageRegistration(id: String, keyId: String, credential: PushCredential): PushCredential = synchronized(LOCK) {
        val keys = PushKeys.generate()
        val offered = if (credential.transport == FCM) credential.withKeys(keys) else credential
        val slot = slot(id, keyId)
        val saved = preferences.edit().putCredential("$slot/offered", offered).putString("$slot/fcm_keys", sealed(keys)).commit()
        check(saved) { "The pairing could not be saved on this phone." }
        offered
    }

    /**
     * Makes staged push state current once its pairing is saved, in one write: if that fails, the next
     * start still finds the slot. Runs at every start too, so a death after the save loses no push.
     */
    fun adoptStaged(): Unit = synchronized(LOCK) {
        val staged = slots()
        if (staged.isEmpty()) return
        for (paired in pairings.accounts()) {
            val id = paired.id
            val slot = slot(id, paired.keyId).takeIf { it in staged } ?: continue
            val edit = preferences.edit().putString("$id/fcm_keys", preferences.getString("$slot/fcm_keys", null))
            preferences.credential("$slot/offered")?.let { edit.putRegistered(id, it, openKeys("$slot/fcm_keys")) }
            if (preferences.getBoolean("$slot/unacknowledged", false)) edit.putBoolean("$id/refresh_pending", true)
            edit.removeAll("$slot/").commit()
        }
    }

    /**
     * The server holds the pending key [keyId] but didn't say which address it has for it, so [id] must
     * reconnect once that key is its own. Call before saving it: a death in between must not lose this.
     */
    fun stagedUnacknowledged(id: String, keyId: String) =
        check(preferences.edit().putBoolean("${slot(id, keyId)}/unacknowledged", true).commit()) { "The pairing could not be saved on this phone." }

    /** Drops the push state of pairings that were neither saved nor left pending. Not for use during a pairing. */
    fun discardStaged(): Unit = synchronized(LOCK) {
        (slots() - pairings.pending().map { slot(it.id, it.keyId) }.toSet()).forEach(::discard)
    }

    /** The FCM push keys a pending pairing offered: only its server can seal to them. */
    fun pendingFcmKeys(id: String, keyId: String): PushKeys? = openKeys("${slot(id, keyId)}/fcm_keys")

    /** What a pending pairing's server should hold for it now: the current address with that attempt's own keys, else what it offered. */
    fun pendingCredential(id: String, keyId: String): PushCredential? {
        val keys = pendingFcmKeys(id, keyId)
        val current = if (transport == UNIFIED_PUSH) unifiedPushCredential(id) else keys?.let { preferences.credential("fcm")?.withKeys(it) }
        return current ?: preferences.credential("${slot(id, keyId)}/offered")
    }

    /** What [id]'s server should hold for the stored pairing now, else what it acknowledged last. Never drops keys the server has: its pushes would then come unsealed. */
    fun currentCredential(id: String): PushCredential? = registered(id).let { registered ->
        latest(id, transport)?.takeUnless { it.p256dh == null && registered?.p256dh != null } ?: registered
    }

    /** True while a pending pairing's server may push to the FCM token. */
    fun fcmOffered(): Boolean = slots().any { preferences.credential("$it/offered")?.transport == FCM }

    /** Where the attempt with device key [keyId] keeps its push state. */
    private fun slot(id: String, keyId: String) = "$id/next/$keyId"

    private fun slots(): Set<String> =
        preferences.all.keys.filter { "/next/" in it }.map { it.substringBeforeLast('/') }.toSet()

    private fun discard(slot: String) {
        preferences.edit().removeAll("$slot/").commit()
    }

    private fun SharedPreferences.Editor.removeAll(prefix: String) = apply {
        preferences.all.keys.filter { it.startsWith(prefix) }.forEach { remove(it) }
    }

    /** Keys for an FCM refresh. A pairing that has none gets them now, so the refresh upgrades it to sealed pushes. */
    fun fcmKeysForRefresh(id: String): PushKeys = synchronized(LOCK) { fcmKeys(id) ?: newFcmKeys(id) }

    /**
     * Plaintext FCM is accepted only while KyIdentity holds no keys for this pairing (one made
     * before KyAuth sent them, not yet refreshed). Once it does, a plaintext challenge can only
     * have been made by the relay or Firebase, so it is refused.
     */
    fun acceptsPlaintextFcm(id: String): Boolean = registered(id)?.p256dh == null

    /** Records a new FCM token; true when KyIdentity holds a stale one for any of [pairingIds]. */
    fun fcmTokenChanged(token: PushCredential, pairingIds: List<String>): Boolean = synchronized(LOCK) {
        require(token.transport == FCM) { "Not an FCM token" }
        val stale = pairingIds.filter { transport == FCM && token.withKeys(fcmKeys(it)) != registered(it) }
        preferences.edit().putCredential("fcm", token.withKeys(null)).putStale(stale).commit()
        stale.isNotEmpty()
    }

    /** Records [id]'s new UnifiedPush endpoint; true when [paired] and KyIdentity holds a stale one. */
    fun endpointChanged(id: String, paired: Boolean, endpoint: PushCredential): Boolean = synchronized(LOCK) {
        require(endpoint.transport == UNIFIED_PUSH) { "Not a UnifiedPush endpoint" }
        val stale = listOf(id).filter { paired && transport == UNIFIED_PUSH && endpoint != registered(it) }
        preferences.edit().putCredential("$id/up", endpoint).remove("$id/broken").putStale(stale).commit()
        stale.isNotEmpty()
    }

    /** In the same write as the new address: a death must not keep only that. */
    private fun SharedPreferences.Editor.putStale(ids: List<String>) = apply { ids.forEach { putBoolean("$it/refresh_pending", true) } }

    /** False when it could not be stored: then drop nothing that only this would replace. */
    fun markRefreshPending(id: String): Boolean = preferences.edit().putBoolean("$id/refresh_pending", true).commit()

    /** UnifiedPush stopped for [id]'s instance: its endpoint is no longer trusted until a new one arrives. */
    fun markBroken(id: String, reason: String) = preferences.edit().putString("$id/broken", reason).apply()

    /**
     * KyIdentity acknowledged [credential] for [id]. Pending clears only if it is still the selected
     * transport's latest: a rotation or transport switch that landed mid-request stays pending.
     */
    fun markRegistered(id: String, credential: PushCredential): Unit = synchronized(LOCK) {
        preferences.edit().putRegistered(id, credential, fcmKeys(id)).commit()
    }

    /** [keys]: the FCM push keys [id] has once this is written. */
    private fun SharedPreferences.Editor.putRegistered(id: String, credential: PushCredential, keys: PushKeys?) = apply {
        putCredential("$id/registered", credential)
        // An FCM token can come from getToken() at pairing with no onNewToken, so the first one
        // acknowledged seeds it. A UnifiedPush endpoint only ever comes from onNewEndpoint: an
        // acknowledgement must never restore one that forgetUnifiedPush retired.
        val token = preferences.credential("fcm")
            ?: credential.takeIf { it.transport == FCM }?.withKeys(null)?.also { putCredential("fcm", it) }
        // No usable credential for the selected transport (a switch awaiting its endpoint) stays pending too.
        val latest = if (transport == UNIFIED_PUSH) unifiedPushCredential(id) else token?.withKeys(keys)
        putBoolean("$id/refresh_pending", latest != credential)
    }

    /**
     * What KyIdentity should hold for [id] on [transport] now. The FCM token is stored alone and joined
     * to the pairing's keys here, so new keys (a keyless pairing's upgrade) make the registration stale.
     */
    private fun latest(id: String, transport: String): PushCredential? =
        if (transport == UNIFIED_PUSH) unifiedPushCredential(id) else preferences.credential("fcm")?.withKeys(fcmKeys(id))

    /** The connector deleted [id]'s registration and keys: its endpoint must not be sent again. */
    fun forgetUnifiedPush(id: String): Unit = synchronized(LOCK) {
        preferences.edit().putCredential("$id/up", null).commit()
    }

    /** The FCM token was deleted: the next one is fetched fresh and seeded by [markRegistered]. */
    fun forgetFcm(): Unit = synchronized(LOCK) {
        preferences.edit().putCredential("fcm", null).commit()
    }

    /** Deletes every piece of [id]'s state, its FCM keys included. Throws when that did not reach storage. */
    fun forget(id: String): Unit = synchronized(LOCK) {
        check(preferences.edit().removeAll("$id/").commit()) { "This phone could not save the change." }
    }

    fun forgetRegistration(id: String) = preferences.edit()
        .putCredential("$id/registered", null)
        .remove("$id/refresh_pending")
        .commit()

    /**
     * Moves the single-pairing layout of older builds to per-id keys, in one commit. The endpoint
     * belongs to connector instance `default`; the registration and FCM keys to the one pairing, or
     * nobody. A pairing whose id is not `default` has no endpoint of its own on UnifiedPush, so it
     * must reconnect. The endpoint is staged first to the server it was offered to: the pairing's,
     * or, unpaired, an unknown one (an older build's failed pairing may have sent it), so no pairing
     * reuses it without retiring it. Staged before the commit, so an interrupted migration stages again.
     */
    private fun migrate(pairings: PairingStore) {
        if (OLD_KEYS.none { key -> preferences.all.keys.any { it == key || it.startsWith(key + "_") } }) return
        val owner = pairings.account()
        val id = owner?.id
        val all = preferences.all
        if (all.keys.any { it.startsWith("up_") }) pairings.stage(PairedAccount.LEGACY_ID, owner?.serverUrl)
        val edit = preferences.edit()
        for ((key, value) in all) {
            val target = when {
                key.startsWith("up_") || key == "broken" -> "${PairedAccount.LEGACY_ID}/$key"
                key.startsWith("registered_") || key == "refresh_pending" || key == "fcm_keys" -> id?.let { "$it/$key" }
                else -> continue
            }
            edit.remove(key)
            if (target != null) edit.put(target, value)
        }
        if (id != null && id != PairedAccount.LEGACY_ID && transport == UNIFIED_PUSH) edit.putBoolean("$id/refresh_pending", true)
        edit.commit()
    }

    private fun SharedPreferences.Editor.put(key: String, value: Any?) = when (value) {
        is Boolean -> putBoolean(key, value)
        is String -> putString(key, value)
        else -> this
    }

    private fun SharedPreferences.credential(prefix: String): PushCredential? = runCatching {
        PushCredential(
            getString("${prefix}_transport", null)!!,
            getString("${prefix}_token", null)!!,
            getString("${prefix}_p256dh", null),
            getString("${prefix}_auth", null),
        )
    }.getOrNull()

    private fun SharedPreferences.Editor.putCredential(prefix: String, credential: PushCredential?) = this
        .putString("${prefix}_transport", credential?.transport)
        .putString("${prefix}_token", credential?.token)
        .putString("${prefix}_p256dh", credential?.p256dh)
        .putString("${prefix}_auth", credential?.auth)

    private companion object {
        fun provider(context: Context): () -> SharedPreferences {
            val appContext = context.applicationContext ?: context
            return { appContext.getSharedPreferences("push", Context.MODE_PRIVATE) }
        }

        // Services and the activity write from different threads; reconcile must see one state.
        val LOCK = Any()
        val OLD_KEYS = listOf("up", "broken", "registered", "refresh_pending", "fcm_keys")
    }
}
