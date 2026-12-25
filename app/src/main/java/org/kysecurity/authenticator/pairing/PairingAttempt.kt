package org.kysecurity.authenticator.pairing

/** The server refused this registration, or it was never sent: its new key is worthless and is deleted. */
class PairingRefused(message: String, cause: Throwable? = null) : IllegalStateException(message, cause)

/** The registration was sent and its outcome is unknown: the server may hold the new key, so the pairing stays pending. */
class PairingUnclear(message: String, cause: Throwable) : IllegalStateException(message, cause)

/**
 * One pairing, first or repeated. A repeated one leaves the stored pairing complete (device key, push
 * keys and entry) until the server has accepted the new one and [PairingStore.save] has replaced it in
 * one commit; only then is the old key deleted. Before the server is asked, the new pairing is stored
 * as a [PendingPairing], and only a [PairingRefused] or that save ends it here. Anything else, a
 * process death included, leaves both, for [PairingCheck] to settle.
 */
class PairingAttempt(
    private val store: PairingStore,
    private val push: PushStore,
    private val keys: DeviceKeys = DeviceSigningKey,
) {
    /**
     * Blocking: call off the main thread, one attempt at a time. [id] is [PairingStore.idFor] the server
     * when the user confirmed, and [agreed] the [PairingStore.others] they were told will lose this phone;
     * nothing is sent if either changed since.
     */
    fun run(
        id: String,
        pairing: QrPairing,
        deviceName: String,
        credential: PushCredential,
        challenge: ByteArray,
        agreed: List<OtherPerson> = emptyList(),
        register: (GeneratedDeviceKey, PushCredential) -> PairedAccount,
    ): PairedAccount {
        // Another pairing finished since: this id may now be another server's, which saving would replace.
        check(store.idFor(pairing.serverUrl) == id) { PAIRINGS_MOVED }
        val userId = requireNotNull(pairing.userId?.takeIf { it.isNotBlank() }) { NEEDS_USER_ID }
        check(store.others(pairing.serverUrl, userId) == agreed) { PAIRINGS_MOVED }
        var sent: PendingPairing? = null
        val paired = try {
            val keyId = store.stageKey(id)
            val offered = push.stageRegistration(id, keyId, credential)
            val key = keys.regenerate(keyId, challenge)
            val pending = PendingPairing(id, keyId, pairing.serverUrl.trimEnd('/'), userId, pairing.username, deviceName.trim())
            store.addPending(pending)
            sent = pending
            register(key, offered)
                .copy(id = id, repairedKeyId = keyId.takeIf { it != id })
                .also { store.save(it) }
        } catch (e: Exception) {
            // Left pending if this fails; the next check then hears that the server doesn't hold the key.
            if (e is PairingRefused) sent?.let { runCatching { store.dropPending(listOf(it.keyId), tryAgain = true) } }
            runCatching { cleanUp() }
            throw if (sent == null || e is PairingRefused) e else PairingUnclear(e.message ?: "Pairing failed", e)
        }
        // Saved, so nothing below can fail the pairing; the next start repeats what did not finish.
        runCatching { cleanUp() }
        return paired
    }

    private companion object {
        const val PAIRINGS_MOVED = "This phone's pairings changed. Try again."
    }

    /** Finishes a saved pairing's push state and removes everything no stored or pending pairing uses. Also run at start, never during an attempt. */
    fun cleanUp() {
        push.adoptStaged()
        push.discardStaged()
        store.deleteUnusedKeys(keys::deleteKey)
    }
}
