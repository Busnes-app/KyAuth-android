package org.kysecurity.authenticator.pairing

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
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
}
