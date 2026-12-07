package org.kysecurity.authenticator.pairing

import android.content.SharedPreferences
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PairingStoreTest {
    private val full = PairedAccount(
        serverUrl = "https://id.example.com", deviceId = "d1", deviceName = "Pixel", username = "alice", userId = "u1",
        canSignOn = true, attestedLevel = "tee", bootState = "verified", attestationReason = "", id = "p1",
    )

    @Test
    fun roundTripsEveryField() {
        val other = PairedAccount("https://other.example", "d2", "Pixel", id = "p2")
        assertEquals(listOf(full, other), PairingStore.decode(PairingStore.encode(listOf(full, other))))
    }

    @Test
    fun missingOrCorruptListIsEmpty() {
        assertEquals(emptyList<PairedAccount>(), PairingStore.decode(null))
        assertEquals(emptyList<PairedAccount>(), PairingStore.decode("not json"))
    }

    @Test
    fun unreadableEntryIsSkipped() {
        val good = PairingStore.encode(listOf(full)).removeSurrounding("[", "]")
        assertEquals(listOf(full), PairingStore.decode("""[{"id":"x"},$good]"""))
    }

    @Test
    fun legacyPairingMigratesWithTheFrozenId() {
        val prefs = mapOf(
            "server_url" to "https://id.example.com", "device_id" to "d1", "device_name" to "Pixel",
            "username" to "alice", "user_id" to "u1", "can_sign_on" to true,
            "attested_level" to "tee", "boot_state" to "verified", "attestation_reason" to "",
            "installation_id" to "install",
        )
        assertEquals(full.copy(id = PairedAccount.LEGACY_ID), PairingStore.legacy(prefs))
    }

    @Test
    fun incompleteLegacyPairingIsDropped() {
        assertNull(PairingStore.legacy(mapOf("server_url" to "https://id.example.com", "device_id" to "d1")))
        assertNull(PairingStore.legacy(mapOf("installation_id" to "install")))
    }

    @Test
    fun savingReplacesTheSameServerOrId() {
        val other = PairedAccount("https://other.example", "d2", "Pixel", id = "p2")
        val repaired = full.copy(serverUrl = "https://ID.example.com:443/", deviceId = "d3", id = "p3")
        assertEquals(listOf(other, repaired), PairingStore.replacing(listOf(full, other), repaired))
        val sameId = other.copy(serverUrl = "https://moved.example")
        assertEquals(listOf(full, sameId), PairingStore.replacing(listOf(full, other), sameId))
    }

    @Test
    fun differentPortIsADifferentServer() {
        val port = full.copy(serverUrl = "https://id.example.com:8443", id = "p2")
        assertEquals(listOf(full, port), PairingStore.replacing(listOf(full), port))
    }

    @Test
    fun heldStoreResolvesFreshPrefsIfCacheEntryIsEvicted() {
        // Models Android's ContextImpl.sSharedPrefsCache: evicting the entry leaves any cached
        // SharedPreferencesImpl orphaned while new lookups get a fresh, empty instance.
        var cached = InMemoryPrefs()
        val held = PairingStore { cached }
        held.save(full)
        assertEquals(listOf(full), PairingStore { cached }.accounts())

        // Simulate cache eviction (deleteSharedPreferences): cached is replaced by a fresh instance.
        cached = InMemoryPrefs()
        val rePaired = full.copy(deviceId = "d-new")
        PairingStore { cached }.stage(rePaired.id, rePaired.serverUrl)
        held.save(rePaired)

        assertEquals(listOf(rePaired), PairingStore { cached }.accounts())
    }

    @Test
    fun inPlaceClearRemovesPairingsIdentifiersAndNextIdForHeldAndFreshStores() {
        val prefs = InMemoryPrefs()
        val held = PairingStore { prefs }
        val first = full.copy(id = PairedAccount.LEGACY_ID)
        val oldIdentifier = held.deviceIdentifier(first.serverUrl)
        held.save(first)
        held.newId() // persists next_id
        held.stage(first.id, first.serverUrl)

        prefs.edit().clear().commit()

        assertTrue(prefs.all.isEmpty())
        assertEquals(emptyList<PairedAccount>(), held.accounts())
        assertEquals(emptyList<PairedAccount>(), PairingStore { prefs }.accounts())
        assertNotEquals(oldIdentifier, held.deviceIdentifier(first.serverUrl))
    }

    private class InMemoryPrefs : SharedPreferences {
        private val data = LinkedHashMap<String, Any?>()

        override fun getAll(): MutableMap<String, *> = LinkedHashMap(data)
        override fun getString(key: String?, defValue: String?): String? = data[key] as? String ?: defValue
        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? = defValues
        override fun getInt(key: String?, defValue: Int): Int = data[key] as? Int ?: defValue
        override fun getLong(key: String?, defValue: Long): Long = data[key] as? Long ?: defValue
        override fun getFloat(key: String?, defValue: Float): Float = data[key] as? Float ?: defValue
        override fun getBoolean(key: String?, defValue: Boolean): Boolean = data[key] as? Boolean ?: defValue
        override fun contains(key: String?): Boolean = key in data
        override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) = Unit
        override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) = Unit

        override fun edit(): SharedPreferences.Editor = object : SharedPreferences.Editor {
            private var clear = false
            private val updates = LinkedHashMap<String, Any?>()
            private val removals = HashSet<String>()

            override fun putString(key: String?, value: String?) = apply { if (key != null) { if (value == null) removals.add(key) else updates[key] = value } }
            override fun putStringSet(key: String?, values: MutableSet<String>?) = this
            override fun putInt(key: String?, value: Int) = apply { if (key != null) updates[key] = value }
            override fun putLong(key: String?, value: Long) = apply { if (key != null) updates[key] = value }
            override fun putFloat(key: String?, value: Float) = apply { if (key != null) updates[key] = value }
            override fun putBoolean(key: String?, value: Boolean) = apply { if (key != null) updates[key] = value }
            override fun remove(key: String?) = apply { if (key != null) { removals.add(key); updates.remove(key) } }
            override fun clear() = apply { clear = true; updates.clear(); removals.clear() }
            override fun commit(): Boolean { apply(); return true }
            override fun apply() {
                if (clear) data.clear()
                removals.forEach { data.remove(it) }
                data.putAll(updates)
            }
        }
    }
}
