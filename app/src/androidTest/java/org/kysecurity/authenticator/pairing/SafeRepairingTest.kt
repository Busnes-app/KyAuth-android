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
        store.accounts().forEach { DeviceSigningKey.deleteKey(it.keyId) }
        store.clear()
        PairingAttempt(store, PushStore(context)).cleanUp()
        context.getSharedPreferences("push", Context.MODE_PRIVATE).edit().clear().commit()
        vault.delete()
    }

    private fun pair(url: String, register: () -> Unit = {}) = PairingAttempt(store, PushStore(context)).run(
        store.idFor(url), url, PushCredential(PushCredential.FCM, "token"), ByteArray(32) { 1 },
    ) { _, _ ->
        register()
        PairedAccount(url, "dev", "Fixture", userId = "u")
    }

    private fun working(url: String): List<Any?> = store.accounts().single { it.serverUrl == url }.let {
        listOf(it, DeviceSigningKey.existingPublicKeyBase64(it.keyId), PushStore(context).fcmKeys(it.id)?.encode())
            .onEach { part -> assertNotNull(part) }
    }

    @Test fun aFailedRePairKeepsEveryKeyAndCode() {
        val (a, b) = working("https://a.example") to working("https://b.example")
        assertThrows(IOException::class.java) { pair("https://a.example") { throw IOException("timeout") } }
        assertEquals(a, working("https://a.example"))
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
