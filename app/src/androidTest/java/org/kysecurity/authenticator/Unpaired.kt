package org.kysecurity.authenticator

import org.kysecurity.authenticator.pairing.DeviceRevokeClient
import org.kysecurity.authenticator.pairing.DeviceSigningKey
import org.kysecurity.authenticator.pairing.PairedAccount
import org.kysecurity.authenticator.pairing.PairingStore

/** The end of an unpair of the only pairing, as after the server's answer. */
internal fun unpaired(activity: MainActivity) {
    val account = PairingStore(activity).accounts().single()
    MainActivity::class.java.getDeclaredMethod("finishUnpair", DeviceRevokeClient.Outcome::class.java, PairedAccount::class.java, String::class.java)
        .apply { isAccessible = true }
        .invoke(activity, DeviceRevokeClient.Outcome.REVOKED, account, DeviceSigningKey.existingPublicKeyBase64(account.keyId))
}
