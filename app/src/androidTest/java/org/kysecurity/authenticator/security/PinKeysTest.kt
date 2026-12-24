package org.kysecurity.authenticator.security

import android.app.KeyguardManager
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.security.KeyStore
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeFalse
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/** The keys behind the PIN, real Keystore. The Android version is passed in: the emulator has only one. */
@RunWith(AndroidJUnit4::class)
class PinKeysTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val key = ByteArray(32) { 7 }
    private val old = listOf("kyauth_credential_pepper", "kyauth_pin_pepper")
    private val lasting = old.map { "${it}_v2" }

    @Before fun setup() {
        reset()
        AppLockManager::class.java.getDeclaredField("activeVaultKey").apply { isAccessible = true }.set(AppLockManager, key.copyOf())
        AppLockManager::class.java.getDeclaredField("isUnlocked").apply { isAccessible = true }.set(AppLockManager, true)
    }

    @After fun reset() {
        AppLockManager.lock()
        context.getSharedPreferences("app_lock", Context.MODE_PRIVATE).edit().clear().commit()
        (old + lasting).forEach(keyStore()::deleteEntry)
        VaultKek.delete()
    }

    private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun opens(sdk: Int): Boolean {
        AppLockManager.lock()
        return AppLockManager.unlockWithPin(context, PIN, sdk = sdk).also { if (it) assertArrayEquals(key, AppLockManager.getVaultKey()) }
    }

    @Test fun theNextUnlockWithThePinMovesItsKeys() {
        AppLockManager.setupPin(context, PIN, sdk = 35) // as every earlier build did on any version
        assertTrue(AppLockManager.pinNeedsRenewal(context, sdk = 34))
        assertFalse(AppLockManager.pinNeedsRenewal(context, sdk = 35))

        assertTrue(opens(sdk = 34))
        assertFalse(AppLockManager.pinNeedsRenewal(context, sdk = 34))
        // What Android does with the screen lock's removal finds nothing any more.
        assertTrue(old.none(keyStore()::containsAlias))
        assertTrue(opens(sdk = 34))
        assertFalse(AppLockManager.unlockWithPin(context, "135790", sdk = 34))
    }

    @Test fun theWaitingTimeIgnoresTheDateAndTime() {
        AppLockManager.setupPin(context, PIN)
        AppLockManager.lock()
        val on = BootTime(5, 10_000)
        assertFalse(AppLockManager.unlockWithPin(context, "135790", now = on))
        assertFalse(AppLockManager.unlockWithPin(context, "135790", now = on))
        assertEquals(PinFailureState(2, on), AppLockManager.getFailureState(context))
        assertFalse(AppLockManager.unlockWithPin(context, PIN, now = on.copy(elapsedSeconds = 10_004)))
        assertFalse(AppLockManager.unlockWithPin(context, PIN, now = BootTime(6, 4))) // restarted
        assertTrue(AppLockManager.unlockWithPin(context, PIN, now = BootTime(6, 5)))
        assertEquals(PinFailureState(), AppLockManager.getFailureState(context))
        assertTrue(BootTime.now(context).let { it.bootCount > 0 && it.elapsedSeconds > 0 })
    }

    @Test fun aPinThatNeedsNothingMovedKeepsItsKeys() {
        AppLockManager.setupPin(context, PIN, sdk = 35)
        assertTrue(opens(sdk = 35))
        assertTrue(old.all(keyStore()::containsAlias))
        assertTrue(lasting.none(keyStore()::containsAlias))
    }

    @Test fun thePinOpensTheVaultWithoutAScreenLock() {
        assumeFalse(context.getSystemService(KeyguardManager::class.java).isDeviceSecure)
        assertThrows(VaultKek.NoSecureLockScreen::class.java) { VaultKek.unwrapCipher() }
        for (sdk in listOf(34, 35)) {
            assertTrue(AppLockManager.isUnlocked())
            AppLockManager.setupPin(context, PIN, sdk)
            assertTrue("API $sdk", opens(sdk))
        }
    }

    @Test fun aDeletedKeyIsToldApartFromAWrongPin() {
        AppLockManager.setupPin(context, PIN, sdk = 35)
        for (alias in old) { // first the one for the vault key, while the PIN itself can still be checked
            keyStore().deleteEntry(alias)
            assertThrows(alias, PepperGone::class.java) { opens(sdk = 34) }
            assertTrue(AppLockManager.getFailureState(context).failedAttempts == 0) // nor does it count towards the wipe
        }
    }

    private companion object {
        const val PIN = "849204"
    }
}
