package org.kysecurity.authenticator.pairing

import android.content.Context
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class PairingStoreMigrationTest {
    @get:org.junit.Rule val secureLockScreen = org.kysecurity.authenticator.SecureLockScreen()

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val prefs = context.getSharedPreferences("pairing_store", Context.MODE_PRIVATE)
    private lateinit var saved: Map<String, *>

    @Before fun keep() { saved = prefs.all.toMap() }

    @After fun restore() {
        val edit = prefs.edit().clear()
        saved.forEach { (k, v) ->
            when (v) {
                is String -> edit.putString(k, v)
                is Boolean -> edit.putBoolean(k, v)
            }
        }
        edit.commit()
    }

    private fun legacy(serverUrl: String = "https://id.example.com") = prefs.edit().clear()
        .putString("server_url", serverUrl).putString("device_id", "d1").putString("device_name", "Pixel")
        .putString("user_id", "u1").putBoolean("can_sign_on", true).putString("installation_id", "install-1")
        .commit()

    @Test
    fun legacyPairingMovesIntoTheListOnce() {
        legacy()
        val store = PairingStore(context)
        val expected = PairedAccount("https://id.example.com", "d1", "Pixel", userId = "u1", canSignOn = true)
        assertEquals(listOf(expected), store.accounts())
        assertFalse(prefs.contains("server_url"))
        assertFalse(prefs.contains("installation_id"))
        assertEquals(listOf(expected), store.accounts())
        assertEquals("install-1", store.deviceIdentifier("https://ID.example.com/"))
    }

    @Test
    fun identifiersDifferPerServerAndSurviveClear() {
        prefs.edit().clear().commit()
        val store = PairingStore(context)
        val a = store.deviceIdentifier("https://a.example")
        val b = store.deviceIdentifier("https://b.example")
        assertNotEquals(a, b)
        store.save(PairedAccount("https://a.example", "d", "Pixel", id = store.idFor("https://a.example")))
        store.clear()
        assertEquals(a, store.deviceIdentifier("https://a.example"))
    }

    @Test
    fun repairKeepsItsServersId() {
        prefs.edit().clear().commit()
        val store = PairingStore(context)
        val id = store.idFor("https://a.example")
        store.save(PairedAccount("https://a.example", "d1", "Pixel", id = id))
        assertEquals(id, store.idFor("https://a.example:443"))
        assertNotEquals(id, store.idFor("https://b.example"))
    }

    @Test
    fun newPairingTakesTheFirstIdThenAStableNextId() {
        prefs.edit().clear().commit()
        val store = PairingStore(context)
        assertEquals(PairedAccount.LEGACY_ID, store.newId())
        store.save(PairedAccount("https://a.example", "d1", "Pixel", id = store.idFor("https://a.example")))
        val next = store.newId()
        assertNotEquals(PairedAccount.LEGACY_ID, next)
        assertEquals(next, store.newId()) // stable until used: its UnifiedPush instance is registered ahead
        assertEquals(next, store.idFor("https://b.example"))
        store.save(PairedAccount("https://b.example", "d2", "Pixel", id = next))
        assertNotEquals(next, store.newId())
        store.remove(PairedAccount.LEGACY_ID)
        assertEquals(PairedAccount.LEGACY_ID, store.newId())
    }

    @Test
    fun downgradedPairingBecomesTheOnlyPairing() {
        prefs.edit().clear().commit()
        val dropped = "migration-test-dropped"
        DeviceSigningKey.regenerate(dropped, ByteArray(32))
        PairingStore(context).save(PairedAccount("https://other.example", "old", "Pixel", id = dropped))
        prefs.edit().putString("server_url", "https://id.example.com").putString("device_id", "d1")
            .putString("device_name", "Pixel").commit()
        assertEquals(listOf("d1"), PairingStore(context).accounts().map { it.deviceId })
        assertNull(DeviceSigningKey.existingPublicKeyBase64(dropped))
    }

    @Test
    fun pairingsDroppedByMigrationStayStagedToTheirServer() {
        prefs.edit().clear().commit()
        // A pairing migrated from a single-pairing build: its push credentials were never staged.
        PairingStore(context).save(PairedAccount("https://x.example", "d1", "Pixel"))
        prefs.edit().putString("installation_id", "install-old").commit() // a downgrade paired, then unpaired
        val store = PairingStore(context)
        assertEquals(emptyList<PairedAccount>(), store.accounts())
        assertTrue(store.stagedElsewhere(PairedAccount.LEGACY_ID, "https://y.example"))
        assertFalse(store.stagedElsewhere(PairedAccount.LEGACY_ID, "https://x.example"))
    }

    @Test
    fun downgradeThatPairedThenUnpairedLeavesNoPairing() {
        prefs.edit().clear().commit()
        val stale = "migration-test-stale"
        DeviceSigningKey.regenerate(stale, ByteArray(32))
        PairingStore(context).save(PairedAccount("https://id.example.com", "d1", "Pixel", id = stale))
        // The older build paired, then unpaired: its unpair keeps only the installation id.
        prefs.edit().putString("installation_id", "install-old").commit()
        assertEquals(emptyList<PairedAccount>(), PairingStore(context).accounts())
        assertFalse(prefs.contains("installation_id"))
        assertNull(DeviceSigningKey.existingPublicKeyBase64(stale))
    }
}
