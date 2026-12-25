package org.kysecurity.authenticator.pairing

import org.junit.Assert.assertNotNull

/** A phone with a fake Keystore. A process death is a copy of what is stored at that moment, read by a new [Phone]. */
internal class Phone(
    val pairingPrefs: InMemoryPrefs = InMemoryPrefs(),
    val pushPrefs: InMemoryPrefs = InMemoryPrefs(),
    val keystore: LinkedHashMap<String, String> = LinkedHashMap(),
) : DeviceKeys {
    val store = PairingStore { pairingPrefs }
    var onDelete: (String) -> Boolean = { true }
    var onGenerated: () -> Unit = {}
    var failGeneration = false

    fun push() = PushStore({ pushPrefs }, store, { String(it) }, { it.toByteArray() })
    fun attempt() = PairingAttempt(store, push(), this)
    fun check() = PairingCheck(store, push(), this)
    fun died() = Phone(pairingPrefs.copy(), pushPrefs.copy(), LinkedHashMap(keystore))
    /** As `MainActivity.finishRemovals` does it. */
    fun started() = apply {
        runCatching { store.finishRemovals { id -> if (store.accounts().none { it.id == id } && store.pending(id).isEmpty()) push().forget(id) } }
        attempt().cleanUp()
    }

    /** As `MainActivity.finishUnpair` does it. */
    fun unpair(id: String) {
        val key = store.accounts().single { it.id == id }.keyId
        store.remove(id)
        deleteKey(key)
        started()
    }

    override fun regenerate(keyId: String, challenge: ByteArray): GeneratedDeviceKey {
        keystore.remove(keyId)
        if (failGeneration) throw IllegalStateException("no key")
        return GeneratedDeviceKey("pub-${++made}", emptyList()).also {
            keystore[keyId] = it.publicKeyBase64
            onGenerated()
        }
    }

    override fun deleteKey(keyId: String): Boolean = onDelete(keyId).also { if (it) keystore.remove(keyId) }

    fun pair(url: String, deviceId: String, userId: String = "u", agreed: List<OtherPerson> = store.others(url, userId), register: (GeneratedDeviceKey) -> Unit = {}): PairedAccount =
        attempt().run(store.idFor(url), code(url, userId), "Pixel", TOKEN, ByteArray(32), agreed) { key, _ ->
            register(key)
            PairedAccount(url, deviceId, "Pixel", userId = userId)
        }

    /** Everything [url]'s pairing needs to keep working: entry, device key, push keys and registration. */
    fun working(url: String): List<Any?> {
        val paired = store.accounts().single { it.serverUrl == url }
        val push = push()
        return listOf(paired, keystore[paired.keyId], push.fcmKeys(paired.id)?.encode(), push.registered(paired.id))
            .onEach { assertNotNull(it) }
    }

    companion object {
        const val PIN = "PIN-314159"
        val TOKEN = PushCredential(PushCredential.FCM, "token")
        private var made = 0

        fun code(url: String, userId: String = "u") = QrPairing(serverUrl = url, pinCode = PIN, userId = userId)
    }
}
