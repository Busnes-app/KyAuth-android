package org.kysecurity.authenticator.pairing

/**
 * One pairing, first or repeated. A repeated one leaves the stored pairing complete (device key, push
 * keys and entry) until the server has accepted the new one and [PairingStore.save] has replaced it in
 * one commit; only then is the old key deleted. A failure or process death before that leaves the old
 * pairing stored, and [cleanUp] removes what the attempt made. The server may have switched to the new
 * key by then: [PairingStore.rePairUnconfirmed] stays true until the user closes the caller's message
 * about the failure ([PairingStore.rePairSettled]), so also after a process death.
 */
class PairingAttempt(
    private val store: PairingStore,
    private val push: PushStore,
    private val keys: DeviceKeys = DeviceSigningKey,
) {
    /** Blocking: call off the main thread, one attempt at a time. [id] is [PairingStore.idFor] the server when the user confirmed. */
    fun run(
        id: String,
        serverUrl: String,
        credential: PushCredential,
        challenge: ByteArray,
        register: (GeneratedDeviceKey, PushCredential) -> PairedAccount,
    ): PairedAccount {
        // Another pairing finished since: this id may now be another server's, which saving would replace.
        check(store.idFor(serverUrl) == id) { "This phone's pairings changed. Try again." }
        val paired = try {
            val keyId = store.stageKey(id)
            val offered = push.stageRegistration(id, keyId, credential)
            val key = keys.regenerate(keyId, challenge)
            store.rePairSent(id)
            register(key, offered)
                .copy(id = id, repairedKeyId = keyId.takeIf { it != id })
                .also(store::save)
        } catch (e: Exception) {
            runCatching { cleanUp() }
            throw e
        }
        // Saved, so nothing below can fail the pairing; the next start repeats what did not finish.
        runCatching { cleanUp() }
        return paired
    }

    /** Finishes a saved pairing's push state and removes everything no stored pairing uses. Also run at start, never during an attempt. */
    fun cleanUp() {
        push.adoptStaged()
        push.discardStaged()
        store.deleteUnusedKeys(keys::deleteKey)
    }
}
