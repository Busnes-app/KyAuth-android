package org.kysecurity.authenticator.security

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.authenticator.mfa.MfaChallenge
import org.kysecurity.authenticator.mfa.MfaPushChallengeStore
import org.kysecurity.authenticator.pairing.PairedAccount
import org.kysecurity.authenticator.pairing.PairingStore
import org.kysecurity.authenticator.pairing.PushCredential
import org.kysecurity.authenticator.pairing.PushStore
import java.io.File
import java.security.KeyStore
import javax.crypto.KeyGenerator

@RunWith(AndroidJUnit4::class)
class SecurityWipeTest {

    private val context = ApplicationProvider.getApplicationContext<Context>()

    @After
    fun cleanup() {
        SecurityWipe.wipe(context)
    }

    @Test
    fun securityWipeClearsEveryPrefsFileAndTheMasterKey() {
        val names = listOf(
            "mfa_push_challenge", "push", "pairing", "identity_passkey", "identity_passkey_store",
            "pairing_store", "kypasswords_pairing",
        )
        names.forEach { context.getSharedPreferences(it, Context.MODE_PRIVATE).edit().putString("k", "v").commit() }
        val masterAlias = "_androidx_security_master_key_"
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
            init(
                KeyGenParameterSpec.Builder(
                    masterAlias,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build(),
            )
        }.generateKey()
        assertTrue(KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.containsAlias(masterAlias))
        SecurityWipe.wipe(context)
        names.forEach {
            assertFalse("$it survived", context.getSharedPreferences(it, Context.MODE_PRIVATE).contains("k"))
        }
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        assertFalse(keyStore.containsAlias(masterAlias))
    }

    @Test
    fun pairingSavedThroughHeldStoreAfterWipeIsVisibleToFreshReaders() {
        val pairingPrefsBefore = context.getSharedPreferences("pairing_store", Context.MODE_PRIVATE)
        val pushPrefsBefore = context.getSharedPreferences("push", Context.MODE_PRIVATE)
        val held = PairingStore(context)
        val heldPush = PushStore(context)
        held.save(PairedAccount("https://id.old.example", "old-dev", "Phone", username = "old", userId = "u0"))
        heldPush.newFcmKeys(PairedAccount.LEGACY_ID)

        SecurityWipe.wipe(context)

        // Live prefs files stay in Android's sSharedPrefsCache rather than being evicted.
        assertSame(pairingPrefsBefore, context.getSharedPreferences("pairing_store", Context.MODE_PRIVATE))
        assertSame(pushPrefsBefore, context.getSharedPreferences("push", Context.MODE_PRIVATE))

        val serverUrl = "https://id.staging.example"
        val id = held.idFor(serverUrl)
        SecurityWipe.stagePairing(context, id, serverUrl)
        val rePaired = PairedAccount(serverUrl, "new-dev", "Phone", username = "alice", userId = "u1", id = id)
        val keys = heldPush.newFcmKeys(id)
        val registered = PushCredential(PushCredential.FCM, "fcm-tok", keys.p256dh, keys.auth)
        held.save(rePaired)
        heldPush.markRegistered(id, registered)

        assertEquals(listOf(rePaired), PairingStore(context).accounts())
        assertEquals(keys.p256dh, PushStore(context).fcmKeys(id)?.p256dh)
        assertEquals(registered, PushStore(context).registered(id))
    }

    @Test
    fun securityWipeLeavesNoPairingPushKeysOrIdentifiersBehind() {
        val pairingStore = PairingStore(context)
        val idA = pairingStore.idFor("https://id.a.example")
        val identifierA = pairingStore.deviceIdentifier("https://id.a.example")
        pairingStore.deviceIdentifier("https://id.b.example")
        SecurityWipe.stagePairing(context, idA, "https://id.a.example")
        pairingStore.save(PairedAccount("https://id.a.example", "dev-a", "Phone", username = "alice", userId = "ua", id = idA))
        val idB = pairingStore.newId()
        pairingStore.save(PairedAccount("https://id.b.example", "dev-b", "Phone", username = "bob", userId = "ub", id = idB))
        pairingStore.newId() // persists next_id for a third server

        val pushStore = PushStore(context)
        val keysA = pushStore.newFcmKeys(idA)
        pushStore.newFcmKeys(idB)
        pushStore.markRegistered(idA, PushCredential(PushCredential.FCM, "fcm-tok", keysA.p256dh, keysA.auth))
        pushStore.endpointChanged(idB, paired = true, PushCredential(PushCredential.UNIFIED_PUSH, "https://push.example/b", "p256", "auth"))
        pushStore.markRefreshPending(idA)
        pushStore.markBroken(idB, "stopped")

        MfaPushChallengeStore(context).save(
            MfaChallenge(
                challengeId = "c1",
                matchDigits = "42",
                decoyDigits = listOf("17"),
                serverUrl = "https://id.a.example",
                purpose = "login",
                expiresAtEpochMs = System.currentTimeMillis() + 60_000,
                pairingId = idA,
                deviceId = "dev-a",
            ),
        )
        context.getSharedPreferences("app_lock", Context.MODE_PRIVATE).edit()
            .putBoolean("local_use", true)
            .putBoolean("pin_enabled", true)
            .putInt("failed_attempts", 3)
            .commit()
        val vaultFile = File(context.filesDir, "totp_vault.bin").apply { writeText("stub") }
        val cacheFile = File(context.cacheDir, "wipe-test.tmp").apply { writeText("stub") }
        assertTrue(KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.containsAlias(PushKeyWrap.ALIAS))

        SecurityWipe.wipe(context)

        assertTrue(PairingStore(context).accounts().isEmpty())
        assertTrue(context.getSharedPreferences("pairing_store", Context.MODE_PRIVATE).all.isEmpty())
        assertTrue(context.getSharedPreferences("push", Context.MODE_PRIVATE).all.isEmpty())
        assertTrue(context.getSharedPreferences("mfa_push_challenge", Context.MODE_PRIVATE).all.isEmpty())
        assertTrue(context.getSharedPreferences("app_lock", Context.MODE_PRIVATE).all.isEmpty())

        val freshPush = PushStore(context)
        assertTrue(freshPush.ids().isEmpty())
        assertNull(freshPush.fcmKeys(idA))
        assertNull(freshPush.fcmKeys(idB))
        assertNull(freshPush.registered(idA))
        assertNull(freshPush.unifiedPushCredential(idB))
        assertNull(freshPush.broken(idB))
        assertFalse(freshPush.refreshPending(idA))

        assertFalse(KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.containsAlias(PushKeyWrap.ALIAS))
        assertFalse(vaultFile.exists())
        assertFalse(cacheFile.exists())

        // installation_ids was wiped too, so the next deviceIdentifier for the same origin is fresh.
        assertNotEquals(identifierA, PairingStore(context).deviceIdentifier("https://id.a.example"))
    }
}
