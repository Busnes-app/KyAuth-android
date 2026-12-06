package org.kysecurity.authenticator

import android.app.Activity
import android.app.Application
import android.app.KeyguardManager
import android.content.Intent
import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.rules.ExternalResource

private const val EMPTY_ACTIVITY_COMPONENT =
    "androidx.test.core.app.InstrumentationActivityInvoker\$EmptyActivity"

/**
 * Test-only: shows [MainActivity] above the keyguard, so a keyguard on the test device cannot
 * stop the activity and trip the lock-on-stop behaviour these tests assert on. The app itself
 * never shows over the lock screen. CI also sets no PIN while these run (see [SecureLockScreen]).
 */
class ShowOverKeyguard : ExternalResource() {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = instrumentation.targetContext.applicationContext as Application

    private val callbacks = object : Application.ActivityLifecycleCallbacks {
        override fun onActivityPreCreated(activity: Activity, savedInstanceState: Bundle?) {
            if (activity is MainActivity) {
                activity.setShowWhenLocked(true)
                activity.setTurnScreenOn(true)
            }
        }
        override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) = Unit
        override fun onActivityStarted(activity: Activity) = Unit
        override fun onActivityResumed(activity: Activity) = Unit
        override fun onActivityPaused(activity: Activity) = Unit
        override fun onActivityStopped(activity: Activity) = Unit
        override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
        override fun onActivityDestroyed(activity: Activity) = Unit
    }

    override fun before() {
        // A one-time CI dismissal can precede the test by minutes. Re-establish
        // the awake, unsecured keyguard precondition without spawning shell commands when already met.
        val power = app.getSystemService(PowerManager::class.java)
        if (!power.isInteractive) {
            shell("input keyevent KEYCODE_WAKEUP")
        }
        val keyguard = app.getSystemService(KeyguardManager::class.java)
        if (!keyguard.isDeviceSecure && keyguard.isKeyguardLocked) {
            shell("wm dismiss-keyguard")
            val deadline = SystemClock.elapsedRealtime() + 5_000
            while (keyguard.isKeyguardLocked && SystemClock.elapsedRealtime() < deadline) {
                SystemClock.sleep(50)
            }
        }
        // Prompt any leftover ActivityScenario EmptyActivity to finish before this test launches.
        app.sendBroadcast(Intent("androidx.test.core.app.InstrumentationActivityInvoker.FINISH_EMPTY_ACTIVITIES"))
        app.registerActivityLifecycleCallbacks(callbacks)
    }

    /**
     * Waits until androidx.test's EmptyActivity is no longer in activity history.
     * Needed before tests that call moveToState(CREATED) or require immediate window focus.
     */
    fun awaitNoEmptyActivity() {
        app.sendBroadcast(Intent("androidx.test.core.app.InstrumentationActivityInvoker.FINISH_EMPTY_ACTIVITIES"))
        val deadline = SystemClock.elapsedRealtime() + 5_000
        while (shell("dumpsys activity activities").lines().any { "Hist" in it && EMPTY_ACTIVITY_COMPONENT in it }) {
            check(SystemClock.elapsedRealtime() < deadline) { "androidx.test's EmptyActivity never finished" }
            SystemClock.sleep(50)
        }
    }

    private fun shell(command: String): String =
        ParcelFileDescriptor.AutoCloseInputStream(
            instrumentation.uiAutomation.executeShellCommand(command),
        ).use { it.readBytes().decodeToString() }

    override fun after() = app.unregisterActivityLifecycleCallbacks(callbacks)
}
