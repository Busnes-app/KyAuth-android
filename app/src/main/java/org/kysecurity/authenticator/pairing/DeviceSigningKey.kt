package org.kysecurity.authenticator.pairing

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Log
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

data class GeneratedDeviceKey(
    val publicKeyBase64: String,
    /** Base64 DER certificates, leaf first; empty when the key was generated without a challenge. */
    val attestationChain: List<String>,
)

/** Creates and deletes device keys by [PairedAccount.keyId]; a test fakes the Keystore here. */
interface DeviceKeys {
    fun regenerate(keyId: String, challenge: ByteArray): GeneratedDeviceKey

    /** True when the key is gone. */
    fun deleteKey(keyId: String): Boolean
}

object DeviceSigningKey : DeviceKeys {
    private const val TAG = "DeviceSigningKey"
    private const val ANDROID_KEY_STORE = "AndroidKeyStore"
    // Storage contract: the alias paired devices already hold. Renaming it makes the lookup miss,
    // silently generates a fresh key the server never saw, and every push signature then fails.
    private const val LEGACY_ALIAS = "kysignon-device-signing-v1"

    /** One key per pairing, named by [PairedAccount.keyId]; the pairing from before KyAuth held several keeps the frozen alias. */
    internal fun alias(keyId: String) =
        if (keyId == PairedAccount.LEGACY_ID) LEGACY_ALIAS else "$LEGACY_ALIAS-$keyId"

    @Volatile
    private var testKeyPair: KeyPair? = null

    fun setTestKeyPair(keyPair: KeyPair?) {
        testKeyPair = keyPair
    }

    fun publicKeyBase64(keyId: String): String {
        testKeyPair?.let {
            return Base64.getEncoder().encodeToString(it.public.encoded)
        }
        val keyStore = KeyStore.getInstance(ANDROID_KEY_STORE).apply { load(null) }
        val publicKey = keyStore.getCertificate(alias(keyId))?.publicKey ?: generate(alias(keyId)).public
        return Base64.getEncoder().encodeToString(publicKey.encoded)
    }

    /** The current key's public half, or null when there is none. Unlike [publicKeyBase64], never creates a key. */
    fun existingPublicKeyBase64(keyId: String): String? = runCatching {
        val publicKey = testKeyPair?.public
            ?: KeyStore.getInstance(ANDROID_KEY_STORE).apply { load(null) }.getCertificate(alias(keyId))?.publicKey
        publicKey?.let { Base64.getEncoder().encodeToString(it.encoded) }
    }.getOrNull()

    fun initSignature(keyId: String): Signature {
        val signature = Signature.getInstance("SHA256withECDSA")
        testKeyPair?.let {
            signature.initSign(it.private)
            return signature
        }
        val keyStore = KeyStore.getInstance(ANDROID_KEY_STORE).apply { load(null) }
        val privateKey = keyStore.getKey(alias(keyId), null) as? PrivateKey
            ?: generate(alias(keyId)).private
        signature.initSign(privateKey)
        return signature
    }

    fun sign(message: ByteArray, signature: Signature): String {
        signature.update(message)
        return Base64.getEncoder().encodeToString(signature.sign())
    }

    override fun deleteKey(keyId: String): Boolean {
        testKeyPair = null
        return runCatching {
            val keyStore = KeyStore.getInstance(ANDROID_KEY_STORE).apply { load(null) }
            if (keyStore.containsAlias(alias(keyId))) {
                keyStore.deleteEntry(alias(keyId))
            }
        }.isSuccess
    }

    /**
     * Creates a fresh device key under [keyId], replacing any there: pass one no stored pairing uses
     * (`PairingStore.stageKey`). StrongBox first, TEE on any failure, and a plain key (empty chain)
     * when the device cannot attest at all. Attestation never fails the pairing.
     */
    override fun regenerate(keyId: String, challenge: ByteArray): GeneratedDeviceKey {
        testKeyPair?.let {
            return GeneratedDeviceKey(Base64.getEncoder().encodeToString(it.public.encoded), emptyList())
        }
        val alias = alias(keyId)
        deleteKey(keyId)
        var attested = true
        val strongBox = runCatching { generateWith(alias, challenge, strongBox = true) }
            .onFailure { Log.w(TAG, "StrongBox attestation failed, trying TEE: ${it.javaClass.name}") }
            .isSuccess
        if (!strongBox) {
            deleteKey(keyId)
            val tee = runCatching { generateWith(alias, challenge, strongBox = false) }
                .onFailure { Log.w(TAG, "TEE attestation failed, using plain key: ${it.javaClass.name}") }
            if (tee.isFailure) {
                deleteKey(keyId)
                generate(alias)
                attested = false
            }
        }
        val keyStore = KeyStore.getInstance(ANDROID_KEY_STORE).apply { load(null) }
        val chain = if (attested) keyStore.getCertificateChain(alias).orEmpty().toList() else emptyList()
        val publicKey = keyStore.getCertificate(alias).publicKey
        return GeneratedDeviceKey(
            publicKeyBase64 = Base64.getEncoder().encodeToString(publicKey.encoded),
            attestationChain = chain.map { Base64.getEncoder().encodeToString(it.encoded) },
        )
    }

    private fun generateWith(alias: String, challenge: ByteArray, strongBox: Boolean) {
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEY_STORE).apply {
            initialize(
                KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setUserAuthenticationRequired(true)
                    .setUserAuthenticationParameters(0, authenticationTypes())
                    .setAttestationChallenge(challenge)
                    .setIsStrongBoxBacked(strongBox)
                    .build(),
            )
        }.generateKeyPair()
    }

    private fun generate(alias: String): KeyPair = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEY_STORE).apply {
        initialize(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, authenticationTypes())
                .build(),
        )
    }.generateKeyPair()

    private fun authenticationTypes(): Int =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
        } else {
            KeyProperties.AUTH_BIOMETRIC_STRONG
        }
}
