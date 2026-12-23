package org.kysecurity.authenticator.pairing

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeFalse
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.util.Base64

/** Only pairing makes a device key. Signing uses the one there is, or fails. */
@RunWith(AndroidJUnit4::class)
class DeviceSigningKeyMissingTest {
    private val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private var created = false

    /** A paired phone's own key is never touched: there the tests are skipped. */
    @Before
    fun startWithoutAKey() = assumeFalse(keyStore.containsAlias(DeviceSigningKey.alias(PairedAccount.LEGACY_ID)))

    @After
    fun clear() {
        if (created) DeviceSigningKey.deleteKey(PairedAccount.LEGACY_ID)
        DeviceSigningKey.deleteKey("missing")
    }

    @Test
    fun signingWithAMissingKeyFailsAndCreatesNone() {
        for (id in listOf(PairedAccount.LEGACY_ID, "missing")) {
            assertThrows(IllegalStateException::class.java) { DeviceSigningKey.initSignature(id) }
            assertFalse(id, keyStore.containsAlias(DeviceSigningKey.alias(id)))
        }
    }

    @Test
    fun aPairingFromBeforeSeveralServersSignsWithItsOldKey() {
        // A real device key would need a screen lock. The alias is written out: old phones hold exactly this one.
        created = true
        val old = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply {
            initialize(
                KeyGenParameterSpec.Builder("kysignon-device-signing-v1", KeyProperties.PURPOSE_SIGN)
                    .setDigests(KeyProperties.DIGEST_SHA256).build(),
            )
        }.generateKeyPair()
        val paired = PairedAccount(serverUrl = "https://a.example", deviceId = "d1", deviceName = "Pixel", username = "alice", userId = "u1")
        val message = "hello".toByteArray()
        val signed = DeviceSigningKey.sign(message, DeviceSigningKey.initSignature(paired.keyId))
        val verifier = Signature.getInstance("SHA256withECDSA").apply { initVerify(old.public); update(message) }
        assertTrue(verifier.verify(Base64.getDecoder().decode(signed)))
    }
}
