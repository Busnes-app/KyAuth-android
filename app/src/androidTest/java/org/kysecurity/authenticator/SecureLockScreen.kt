package org.kysecurity.authenticator

import android.app.KeyguardManager
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.rules.ExternalResource

/**
 * Gives the Keystore tests the secure lock screen they need, only for as long as they run.
 * CI sets no PIN up front: a PIN keyguard on the emulator can re-appear at any moment and
 * briefly stop the UI tests' activity, which locks the app. A device that already has a
 * credential (a developer's own) is left alone.
 */
class SecureLockScreen : ExternalResource() {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val keyguard = instrumentation.targetContext.getSystemService(KeyguardManager::class.java)
    var setHere = false
        private set

    override fun before() {
        if (!keyguard.isDeviceSecure) set()
    }

    /** What the person does in Android's settings. Never for a credential this rule did not set. */
    fun remove() {
        check(setHere) { "This device has its own screen lock" }
        shell("locksettings clear --old $PIN")
        setHere = false
        await(secure = false)
    }

    fun set() {
        shell("locksettings set-pin $PIN")
        setHere = true
        await(secure = true)
    }

    private fun await(secure: Boolean) {
        val deadline = SystemClock.elapsedRealtime() + 5_000
        while (keyguard.isDeviceSecure != secure) {
            check(SystemClock.elapsedRealtime() < deadline) { "Could not change the test lock screen PIN" }
            SystemClock.sleep(100)
        }
    }

    override fun after() {
        if (setHere) shell("locksettings clear --old $PIN")
    }

    private fun shell(command: String) {
        ParcelFileDescriptor.AutoCloseInputStream(instrumentation.uiAutomation.executeShellCommand(command)).use { it.readBytes() }
    }

    private companion object {
        const val PIN = "246810"
    }
}
