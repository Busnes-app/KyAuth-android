package org.kysecurity.authenticator.pairing

import android.app.KeyguardManager
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64

@RunWith(AndroidJUnit4::class)
class DeviceSigningKeyAttestationTest {
    @get:org.junit.Rule val secureLockScreen = org.kysecurity.authenticator.SecureLockScreen()

    private val keyAttestationOid = "1.3.6.1.4.1.11129.2.1.17"

    @Before
    fun requireSecureLock() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        assumeTrue(context.getSystemService(KeyguardManager::class.java).isDeviceSecure)
    }

    // Test pairings only: a paired device's keys are never touched.
    private val id = "attestation-test"
    private val other = "attestation-test-other"

    @After fun tearDown() {
        DeviceSigningKey.deleteKey(id)
        DeviceSigningKey.deleteKey(other)
    }

    private fun leaf(generated: GeneratedDeviceKey): X509Certificate =
        CertificateFactory.getInstance("X.509").generateCertificate(
            ByteArrayInputStream(Base64.getDecoder().decode(generated.attestationChain[0])),
        ) as X509Certificate

    private fun ByteArray.contains(needle: ByteArray) =
        (0..size - needle.size).any { i -> needle.indices.all { this[i + it] == needle[it] } }

    @Test
    fun regenerate_returnsChainWhoseLeafMatchesPublicKey() {
        val generated = DeviceSigningKey.regenerate(id, ByteArray(32) { it.toByte() })
        assertTrue("chain expected on any KeyMint device", generated.attestationChain.isNotEmpty())
        val leaf = leaf(generated)
        assertNotNull("leaf carries the attestation extension", leaf.getExtensionValue(keyAttestationOid))
        assertEquals(generated.publicKeyBase64, Base64.getEncoder().encodeToString(leaf.publicKey.encoded))
        assertEquals(generated.publicKeyBase64, DeviceSigningKey.existingPublicKeyBase64(id))
        val level = AttestationReason.leafSecurityLevel(generated.attestationChain[0])
        assertTrue("leaf security level parses: $level", level in 0..2)
    }

    @Test
    fun regenerate_replacesThePreviousKey() {
        val a = DeviceSigningKey.regenerate(id, ByteArray(32) { 1 })
        val b = DeviceSigningKey.regenerate(id, ByteArray(32) { 2 })
        assertNotEquals(a.publicKeyBase64, b.publicKeyBase64)
        assertEquals(b.publicKeyBase64, DeviceSigningKey.existingPublicKeyBase64(id))
    }

    @Test
    fun pairingsHaveIndependentKeys() {
        val a = DeviceSigningKey.regenerate(id, ByteArray(32) { 1 })
        val b = DeviceSigningKey.regenerate(other, ByteArray(32) { 2 })
        assertNotEquals(a.publicKeyBase64, b.publicKeyBase64)
        DeviceSigningKey.deleteKey(other)
        assertEquals(a.publicKeyBase64, DeviceSigningKey.existingPublicKeyBase64(id))
        assertNull(DeviceSigningKey.existingPublicKeyBase64(other))
    }

    @Test
    fun regenerate_attestsTheGivenChallenge() {
        val first = ByteArray(32) { (it * 7 + 3).toByte() }
        val second = ByteArray(32) { (it * 11 + 5).toByte() }
        val a = leaf(DeviceSigningKey.regenerate(id, first)).getExtensionValue(keyAttestationOid)
        assertTrue("leaf attests the challenge", a.contains(first))
        val b = leaf(DeviceSigningKey.regenerate(id, second)).getExtensionValue(keyAttestationOid)
        assertTrue("leaf attests the new challenge", b.contains(second))
        assertFalse("new leaf does not carry the old challenge", b.contains(first))
    }
}
