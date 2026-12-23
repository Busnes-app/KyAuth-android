package org.kysecurity.authenticator.pairing

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.security.KeyStoreException
import java.security.Signature
import java.util.Base64

/** Only pairing makes a device key. Signing uses the one there is, or says why it can't. Uses key names no pairing has. */
@RunWith(AndroidJUnit4::class)
class DeviceSigningKeyMissingTest {
    private companion object {
        const val PAIRED = "missing-test-paired"
        const val MISSING = "missing-test-none"
    }

    @After
    fun clear() {
        DeviceSigningKey.deleteKey(PAIRED)
        DeviceSigningKey.deleteKey(MISSING)
    }

    @Test
    fun signingWithAMissingKeySaysItIsGoneAndCreatesNone() {
        assertThrows(DeviceKeyGone::class.java) { DeviceSigningKey.initSignature(MISSING) }
        assertNull(DeviceSigningKey.existingPublicKeyBase64(MISSING))
        assertFalse(DeviceSigningKey.openKeyStore().containsAlias(DeviceSigningKey.alias(MISSING)))
    }

    @Test
    fun aKeystoreThatFailsNeverLooksLikeAMissingKey() {
        makeTestDeviceKey(PAIRED)
        withFailingKeyStore {
            for (id in listOf(PAIRED, MISSING)) {
                assertThrows(KeyStoreException::class.java) { DeviceSigningKey.initSignature(id) }
                assertThrows(KeyStoreException::class.java) { DeviceSigningKey.existingPublicKeyBase64(id) }
                assertFalse(DeviceSigningKey.deleteKey(id))
            }
        }
        assertNotNull(DeviceSigningKey.existingPublicKeyBase64(PAIRED))
    }

    /** `DeviceSigningKeyTest` pins the names, the one from before several servers included. */
    @Test
    fun aPairingSignsWithTheKeyMadeForIt() {
        val made = makeTestDeviceKey(PAIRED)
        val message = "hello".toByteArray()
        val signed = DeviceSigningKey.sign(message, DeviceSigningKey.initSignature(PAIRED))
        val verifier = Signature.getInstance("SHA256withECDSA").apply { initVerify(made.public); update(message) }
        assertTrue(verifier.verify(Base64.getDecoder().decode(signed)))
    }
}
