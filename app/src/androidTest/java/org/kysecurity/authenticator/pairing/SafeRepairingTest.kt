package org.kysecurity.authenticator.pairing

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.authenticator.SecureLockScreen
import java.io.File
import java.io.IOException

/** [PairingAttempt] with the real Keystore and prefs; `PairingAttemptTest` covers every step on the JVM. */
@RunWith(AndroidJUnit4::class)
class SafeRepairingTest {
    @get:org.junit.Rule val secureLockScreen = SecureLockScreen()

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val store = PairingStore(context)
    private val vault = File(context.filesDir, "totp_vault.bin")
    private val codes = ByteArray(64) { it.toByte() }

    @Before fun setup() {
        reset()
        vault.writeBytes(codes)
        pair("https://a.example")
        pair("https://b.example")
    }

    @After fun reset() {
        (store.accounts().map { it.keyId } + store.pending().map { it.keyId }).forEach { DeviceSigningKey.deleteKey(it) }
        store.clear()
        PairingAttempt(store, PushStore(context)).cleanUp()
        context.getSharedPreferences("push", Context.MODE_PRIVATE).edit().clear().commit()
        vault.delete()
    }

    private fun pair(url: String, register: () -> Unit = {}) = PairingAttempt(store, PushStore(context)).run(
        store.idFor(url), QrPairing(serverUrl = url, pinCode = "123456", userId = "u"), "Fixture", PushCredential(PushCredential.FCM, "token"), ByteArray(32) { 1 },
    ) { _, _ ->
        register()
        PairedAccount(url, "dev", "Fixture", userId = "u")
    }

    private fun working(url: String): List<Any?> = store.accounts().single { it.serverUrl == url }.let {
        listOf(it, DeviceSigningKey.existingPublicKeyBase64(it.keyId), PushStore(context).fcmKeys(it.id)?.encode())
            .onEach { part -> assertNotNull(part) }
    }

    @Test fun anUnclearRePairKeepsEveryKeyAndCode() {
        val (a, b) = working("https://a.example") to working("https://b.example")
        assertThrows(PairingUnclear::class.java) { pair("https://a.example") { throw IOException("timeout") } }
        PairingAttempt(PairingStore(context), PushStore(context)).cleanUp() // the next start
        assertEquals(a, working("https://a.example"))
        assertEquals(b, working("https://b.example"))
        assertArrayEquals(codes, vault.readBytes())
        val pending = PairingStore(context).pending().single()
        assertNotNull(DeviceSigningKey.existingPublicKeyBase64(pending.keyId))
        assertNotNull(PushStore(context).pendingFcmKeys(pending.id, pending.keyId))
    }

    @Test fun aCheckKeepsTheKeyTheServerHolds() {
        val b = working("https://b.example")
        for (newKeyHeld in listOf(false, true)) {
            val a = working("https://a.example")
            assertThrows(PairingUnclear::class.java) { pair("https://a.example") { throw IOException("timeout") } }
            val pending = store.pending().single()
            val new = DeviceSigningKey.existingPublicKeyBase64(pending.keyId)
            val check = PairingCheck(store, PushStore(context))
            var outcome: PairingCheck.Outcome? = null
            check.run(check.questions(pending.id, pending.deviceId), { question, answer ->
                answer(if (question.pending == newKeyHeld) KeyAnswer.HELD else KeyAnswer.NOT_HELD)
            }) { outcome = it }
            assertTrue(outcome is PairingCheck.Outcome.Confirmed)
            val held = working("https://a.example")
            assertEquals(if (newKeyHeld) new else a[1], held[1])
            val gone = if (newKeyHeld) (a[0] as PairedAccount).keyId else pending.keyId
            assertNull(DeviceSigningKey.existingPublicKeyBase64(gone))
        }
        assertEquals(b, working("https://b.example"))
        assertArrayEquals(codes, vault.readBytes())
    }

    @Test fun aRePairReplacesOnlyItsOwnKey() {
        val (a, b) = working("https://a.example") to working("https://b.example")
        pair("https://a.example")
        assertNotEquals(a[1], working("https://a.example")[1])
        assertNull(DeviceSigningKey.existingPublicKeyBase64((a[0] as PairedAccount).keyId))
        assertEquals(b, working("https://b.example"))
        assertArrayEquals(codes, vault.readBytes())
    }
}
