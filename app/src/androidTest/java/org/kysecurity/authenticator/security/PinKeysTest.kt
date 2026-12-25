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
        assertEquals(PinFailureState(2, on), AppLockManager.getFailureState(context, on))
        assertFalse(AppLockManager.unlockWithPin(context, PIN, now = on.copy(elapsedSeconds = 10_004)))
        assertFalse(AppLockManager.unlockWithPin(context, PIN, now = BootTime(6, 4))) // restarted
        assertTrue(AppLockManager.unlockWithPin(context, PIN, now = BootTime(6, 5)))
        assertEquals(PinFailureState(), AppLockManager.getFailureState(context))
        assertTrue(BootTime.now(context).let { it.bootCount > 0 && it.elapsedSeconds > 0 })
    }

    @Test fun aWaitFromAnOlderVersionStartsAnewOnce() {
        context.getSharedPreferences("app_lock", Context.MODE_PRIVATE).edit()
            .putInt("failed_attempts", 4).putLong("retry_after_epoch_sec", System.currentTimeMillis() / 1000 + 250).commit()
        val first = BootTime(5, 10_000)
        val later = BootTime(5, 10_100)
        assertEquals(PinFailureState(4, first), AppLockManager.getFailureState(context, first))
        assertEquals(PinFailureState(4, first), AppLockManager.getFailureState(context, later)) // not again
        assertEquals(200, PinFailurePolicy.secondsUntilRetry(AppLockManager.getFailureState(context, later), later))
        // After a restart it is stored too, so the old time can't come round again.
        assertEquals(PinFailureState(4, BootTime(5, 0)), AppLockManager.getFailureState(context, BootTime(5, 10)))
        assertEquals(PinFailureState(4, BootTime(5, 0)), AppLockManager.getFailureState(context, first))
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

/** The screen lock is really removed here, which ends the key behind the fingerprint. */
@RunWith(AndroidJUnit4::class)
class ScreenLockRemovedTest {
    @get:org.junit.Rule val screenLock = org.kysecurity.authenticator.SecureLockScreen()

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val key = ByteArray(32) { 7 }

    @Before fun setup() {
        org.junit.Assume.assumeTrue(screenLock.setHere)
        reset()
        AppLockManager::class.java.getDeclaredField("activeVaultKey").apply { isAccessible = true }.set(AppLockManager, key.copyOf())
        AppLockManager::class.java.getDeclaredField("isUnlocked").apply { isAccessible = true }.set(AppLockManager, true)
        AppLockManager.setupPin(context, PIN, sdk = 34)
        VaultKek.wrap(key)
    }

    @After fun reset() {
        AppLockManager.lock()
        context.getSharedPreferences("app_lock", Context.MODE_PRIVATE).edit().clear().commit()
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.let { store ->
            listOf("kyauth_credential_pepper_v2", "kyauth_pin_pepper_v2").forEach(store::deleteEntry)
        }
        VaultKek.delete()
    }

    private fun opensWithPin(): Boolean {
        AppLockManager.lock()
        return AppLockManager.unlockWithPin(context, PIN, sdk = 34).also { if (it) assertArrayEquals(key, AppLockManager.getVaultKey()) }
    }

    @Test fun aKeyThatDiedWithTheScreenLockIsNeverWrappedUnder() {
        val before = publicKey()
        screenLock.remove()
        assertThrows(VaultKek.NoSecureLockScreen::class.java) { VaultKek.wrap(key) }
        screenLock.set()
        VaultKek.wrap(key)
        assertFalse(before.contentEquals(publicKey()))
        VaultKek.unwrapCipher() // throws for a dead key
        val after = publicKey()
        VaultKek.wrap(key)
        assertArrayEquals(after, publicKey()) // a working key stays
    }

    @Test fun aDeadKeyIsReplacedAndAnyOtherFailureKeepsIt() {
        val before = publicKey()
        assertThrows(java.security.ProviderException::class.java) {
            VaultKek.wrap(key) { throw java.security.ProviderException("the Keystore is busy") }
        }
        assertArrayEquals(before, publicKey())
        VaultKek.wrap(key) {
            throw java.security.InvalidKeyException(android.security.keystore.KeyPermanentlyInvalidatedException())
        }
        assertFalse(before.contentEquals(publicKey()))
        VaultKek.unwrapCipher()
    }

    @Test fun theLastKeyToTheCodesCannotBeSwitchedOff() {
        screenLock.remove()
        assertTrue(opensWithPin())
        assertThrows(IllegalStateException::class.java) { AppLockManager.disablePin(context) }
        assertTrue(AppLockManager.isPinEnabled(context))
        assertTrue(opensWithPin())

        screenLock.set()
        AppLockManager.disablePin(context)
        assertFalse(AppLockManager.isPinEnabled(context))
        VaultKek.unwrapCipher()
    }

    @Test fun thePinIsNotSwitchedOffWhileLocked() {
        AppLockManager.lock()
        assertThrows(IllegalStateException::class.java) { AppLockManager.disablePin(context) }
        assertTrue(AppLockManager.isPinEnabled(context))
    }

    @Test fun anOlderPinMustBeSetAgainToBeSwitchedOn() {
        AppLockManager.setupPin(context, PIN, sdk = 35)
        AppLockManager.disablePin(context)
        assertThrows(IllegalStateException::class.java) { AppLockManager.enablePin(context, sdk = 34) }
        assertFalse(AppLockManager.isPinEnabled(context))
        AppLockManager.setupPin(context, PIN, sdk = 34)
        AppLockManager.disablePin(context)
        AppLockManager.enablePin(context, sdk = 34)
        assertTrue(AppLockManager.isPinEnabled(context))
    }

    private fun publicKey(): ByteArray =
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.getCertificate("kyauth_vault_kek").publicKey.encoded

    private companion object {
        const val PIN = "849204"
    }
}
