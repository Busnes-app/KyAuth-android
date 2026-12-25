package org.kysecurity.authenticator.mfa

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import org.json.JSONObject
import org.kysecurity.authenticator.BuildConfig
import org.kysecurity.authenticator.MainActivity
import org.kysecurity.authenticator.R
import org.kysecurity.authenticator.pairing.PairedAccount
import org.kysecurity.authenticator.pairing.PairingStore
import org.kysecurity.authenticator.pairing.PendingPairing
import org.kysecurity.authenticator.pairing.PushKeys
import org.kysecurity.authenticator.pairing.PushStore

/** The one receive path for every push transport: parse, save, notify. */
object IncomingPush {
    internal const val CHANNEL_ID = "kyauth_mfa_push"
    private const val RECONNECT_NOTIFICATION_ID = 1
    internal const val CLOCK_NOTIFICATION_ID = 2
    /** The clock notice and its notification come and go together. */
    private val CLOCK = Any()
    /** Fields KyIdentity puts only in sealed pushes; the parser reads the username under both keys. */
    private val SEALED_ONLY = setOf("username", "user")

    /**
     * A request for [paired]; anything not naming its server, device and account is dropped. One that only
     * this phone's clock speaks against is not shown either, but the person is told. [sealedToKey]: see [MfaChallenge].
     */
    fun handle(context: Context, data: Map<String, String>, paired: PairedAccount, sealedToKey: String? = null) {
        val challenge = runCatching { MfaPushChallengeParser.parse(data, paired) }.getOrElse {
            if (it is ClockMismatch) tellAboutClock(context)
            return
        }
        synchronized(CLOCK) {
            MfaPushChallengeStore(context).save(challenge.copy(sealedToKey = sealedToKey)) // ends the clock notice
            NotificationManagerCompat.from(context).cancel(CLOCK_NOTIFICATION_ID)
        }
        notify(context, challenge.challengeId.hashCode(), "${BuildConfig.BRAND_NAME} sign-in request", "Tap to review the sign-in request.")
    }

    /**
     * A decrypted UnifiedPush message, for the pairing whose connector instance received it: the stored
     * one if it names that device, else a pending one. Both use the instance's keys, so only its device
     * and account tell them apart.
     */
    fun handleUnifiedPush(context: Context, data: Map<String, String>, instance: String) {
        val store = PairingStore(context)
        val stored = store.accounts().firstOrNull { it.id == instance }
        if (stored != null && data["deviceId"]?.trim() == stored.deviceId) return handle(context, data, stored)
        handlePending(context, data, store.pending(instance))
    }

    /** An FCM data message, for the pairing it is sealed to; false when no pairing accepts it. */
    fun handleFcm(context: Context, data: Map<String, String>): Boolean {
        val store = PushStore(context)
        val pairings = PairingStore(context)
        fcmRoute(data, pairings.accounts(), store::fcmKeys, store::acceptsPlaintextFcm)?.let { (paired, fields) ->
            handle(context, fields, paired, sealedToKey = paired.keyId.takeIf { "kyauth" in data })
            return true
        }
        val (pending, fields) = pendingFcmRoute(data, pairings.pending()) { store.pendingFcmKeys(it.id, it.keyId) } ?: return false
        return handlePending(context, fields, listOf(pending), sealedToKey = pending.keyId)
    }

    /**
     * A message that opened with a pending pairing's push keys: only its server has them, so the device
     * ID it names is that server's. Learned before the request is stored; false when it is for nobody here.
     */
    private fun handlePending(context: Context, fields: Map<String, String>, pending: List<PendingPairing>, sealedToKey: String? = null): Boolean {
        val paired = pendingDevice(fields, pending) ?: return false
        runCatching { PairingStore(context).learnDeviceId(paired.id, checkNotNull(paired.userId), paired.deviceId) }.onFailure { return false }
        handle(context, fields, paired, sealedToKey)
        return true
    }

    /**
     * The pairing that may answer [challenge], or null: the stored or pending one that is exactly the
     * device it names.
     */
    internal fun answering(challenge: MfaChallenge, stored: List<PairedAccount>, pending: List<PendingPairing>): PairedAccount? =
        (stored + pending.mapNotNull { it.paired() }).firstOrNull { it.id == challenge.pairingId && it.deviceId == challenge.deviceId }

    /** The newest of [pending] for the account that [fields] name, with the device ID they name; else null. */
    internal fun pendingDevice(fields: Map<String, String>, pending: List<PendingPairing>): PairedAccount? {
        val deviceId = fields["deviceId"]?.trim()?.ifEmpty { null } ?: return null
        val userId = fields["deviceUserId"]?.trim()
        return pending.firstOrNull { it.userId == userId }?.copy(deviceId = deviceId)?.paired()
    }

    /** The pending pairing whose own push keys open a sealed FCM message. Never a plaintext one: the relay or Firebase could have made it. */
    internal fun pendingFcmRoute(
        data: Map<String, String>,
        pending: List<PendingPairing>,
        keys: (PendingPairing) -> PushKeys?,
    ): Pair<PendingPairing, Map<String, String>>? = pending.firstNotNullOfOrNull { attempt ->
        if ("kyauth" !in data) null else fcmData(data, keys(attempt), plaintextAllowed = false)?.let { attempt to it }
    }

    /** Only the paired server, device and account are accepted; anything else is null. */
    internal fun challenge(data: Map<String, String>, paired: PairedAccount?, nowMs: Long = System.currentTimeMillis()): MfaChallenge? =
        runCatching { MfaPushChallengeParser.parse(data, paired, nowMs) }.getOrNull()

    /**
     * The pairing an FCM message is for, and its fields. A sealed push belongs to the pairing whose
     * keys open it: AES-GCM authenticates, so no other pairing's keys can. A plaintext push goes only
     * to the pairing it names by `deviceId`, and only if that pairing accepts plaintext.
     */
    internal fun fcmRoute(
        data: Map<String, String>,
        pairings: List<PairedAccount>,
        keys: (String) -> PushKeys?,
        plaintextAllowed: (String) -> Boolean,
    ): Pair<PairedAccount, Map<String, String>>? = pairings.firstNotNullOfOrNull { paired ->
        if ("kyauth" in data) {
            fcmData(data, keys(paired.id) ?: return@firstNotNullOfOrNull null, plaintextAllowed = false)
        } else {
            fcmData(data, null, plaintextAllowed(paired.id))?.takeIf { it["deviceId"]?.trim() == paired.deviceId }
        }?.let { paired to it }
    }

    /**
     * A sealed push (`kyauth`, RFC 8291) opens only with [keys], and only its decrypted fields are
     * used. A plaintext push is accepted only when [plaintextAllowed] (KyIdentity holds no keys for
     * this device): otherwise the relay or Firebase could inject requests. KyIdentity sends the
     * username only sealed, so a plaintext push's username is dropped: it could only be theirs.
     */
    internal fun fcmData(data: Map<String, String>, keys: PushKeys?, plaintextAllowed: Boolean): Map<String, String>? {
        val sealed = data["kyauth"] ?: return data.takeIf { plaintextAllowed }?.minus(SEALED_ONLY)
        if (keys == null) return null
        return runCatching { jsonData(WebPush.decrypt(PushKeys.unb64(sealed), keys)) }.getOrNull()
    }

    /** A decrypted push body: a flat JSON object of strings, else null. */
    internal fun jsonData(content: ByteArray): Map<String, String>? = runCatching {
        val json = JSONObject(String(content, Charsets.UTF_8))
        json.keys().asSequence().associateWith { json.get(it) as String }
    }.getOrNull()

    fun notifyReconnect(context: Context) =
        notify(context, RECONNECT_NOTIFICATION_ID, "Reconnect sign-in requests", "Open ${BuildConfig.BRAND_NAME} to keep receiving sign-in requests.")

    private fun tellAboutClock(context: Context) = synchronized(CLOCK) {
        MfaPushChallengeStore(context).clockNotice = true
        notify(context, CLOCK_NOTIFICATION_ID, context.getString(R.string.clock_notice_title), context.getString(R.string.clock_notification))
    }

    fun closeClockNotice(context: Context) = synchronized(CLOCK) {
        MfaPushChallengeStore(context).clockNotice = false
        NotificationManagerCompat.from(context).cancel(CLOCK_NOTIFICATION_ID)
    }

    fun ensureChannel(context: Context) {
        val channel = NotificationChannel(CHANNEL_ID, "${BuildConfig.BRAND_NAME} sign-in requests", NotificationManager.IMPORTANCE_HIGH)
        context.getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
    }

    private fun notify(context: Context, id: Int, title: String, text: String) {
        if (ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) return
        ensureChannel(context)
        val intent = Intent(context, MainActivity::class.java).apply {
            // SINGLE_TOP: an open KyAuth takes the tap in onResume instead of being recreated behind a new window.
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            context, 0, intent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_nav_lock)
            .setContentTitle(title)
            .setContentText(text)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_STATUS)
            .setVisibility(NotificationCompat.VISIBILITY_SECRET)
            .setAutoCancel(true)
            .setContentIntent(pendingIntent)
            .build()
        NotificationManagerCompat.from(context).notify(id, notification)
    }
}
