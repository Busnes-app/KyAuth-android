package org.kysecurity.authenticator.pairing

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStoreException

/** A device key under [keyId] that needs no screen lock, unlike a real one. */
internal fun makeTestDeviceKey(keyId: String): KeyPair = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply {
    initialize(
        KeyGenParameterSpec.Builder(DeviceSigningKey.alias(keyId), KeyProperties.PURPOSE_SIGN)
            .setDigests(KeyProperties.DIGEST_SHA256).build(),
    )
}.generateKeyPair()

/** Runs [body] while every device key lookup fails, as when the Keystore service is down for a moment. */
internal fun <T> withFailingKeyStore(body: () -> T): T {
    DeviceSigningKey.keyStore = { throw KeyStoreException("keystore is down") }
    try {
        return body()
    } finally {
        DeviceSigningKey.keyStore = DeviceSigningKey::openKeyStore
    }
}
