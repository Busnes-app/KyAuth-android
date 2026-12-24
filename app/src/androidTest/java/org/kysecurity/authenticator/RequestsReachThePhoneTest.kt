package org.kysecurity.authenticator

import android.content.Context
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.core.graphics.Insets
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.authenticator.mfa.MfaChallenge
import org.kysecurity.authenticator.mfa.MfaPushChallengeStore
import org.kysecurity.authenticator.mfa.MfaResponseResult
import org.kysecurity.authenticator.mfa.NotificationAccess
import org.kysecurity.authenticator.pairing.ChannelPush
import org.kysecurity.authenticator.pairing.DeviceRevokeClient
import org.kysecurity.authenticator.pairing.DeviceSigningKey
import org.kysecurity.authenticator.pairing.PairedAccount
import org.kysecurity.authenticator.pairing.PairingStore
import org.kysecurity.authenticator.pairing.PushCredential
import org.kysecurity.authenticator.pairing.PushStore
import org.kysecurity.authenticator.pairing.makeTestDeviceKey
import org.kysecurity.authenticator.security.AppLockManager

/** A request arrives, shows and can be answered, and a pairing stays while its server may still ask. Android's own dialogs are faked. */
@RunWith(AndroidJUnit4::class)
class RequestsReachThePhoneTest {
    @get:org.junit.Rule val showOverKeyguard = ShowOverKeyguard()

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val paired = PairedAccount("https://a.example", "dev-a", "Fixture", username = "alice", userId = "ua", repairedKeyId = "requests-reach-test")
    private var asked = 0

    @Before fun setup() {
        MainActivity.liveFcmCredential = { Result.failure(IllegalStateException("no Firebase in this test")) }
        NotificationAccess.mayAsk = { false }
        NotificationAccess.ask = { asked++ }
        NotificationAccess.shown = { true }
        PairingStore(context).save(paired)
        unlock()
    }

    @After fun cleanup() {
        AppLockManager.lock()
        MainActivity.liveFcmCredential = ChannelPush::fcmCredential
        NotificationAccess.mayAsk = NotificationAccess::systemMayAsk
        NotificationAccess.ask = NotificationAccess::systemAsk
        NotificationAccess.shown = NotificationAccess::systemShows
        MfaPushChallengeStore(context).clearAll()
        PairingStore(context).clear()
        for (name in listOf("push", "app_lock")) context.getSharedPreferences(name, Context.MODE_PRIVATE).edit().clear().commit()
        DeviceSigningKey.deleteKey(paired.keyId)
    }

    private fun unlock() = InstrumentationRegistry.getInstrumentation().runOnMainSync {
        for ((field, value) in mapOf("activeVaultKey" to ByteArray(32) { 9 }, "isUnlocked" to true)) {
            AppLockManager::class.java.getDeclaredField(field).apply { isAccessible = true }.set(AppLockManager, value)
        }
    }

    private fun views(view: View): List<View> =
        listOf(view) + if (view is ViewGroup) (0 until view.childCount).flatMap { views(view.getChildAt(it)) } else emptyList()

    private fun texts(view: View) = views(view).filterIsInstance<TextView>().map { it.text.toString() }

    private fun button(view: View, label: String) = views(view).filterIsInstance<Button>().single { it.text.toString() == label }

    private fun call(activity: MainActivity, name: String, vararg args: Pair<Class<*>, Any?>): Any? =
        MainActivity::class.java.getDeclaredMethod(name, *args.map { it.first }.toTypedArray())
            .apply { isAccessible = true }.invoke(activity, *args.map { it.second }.toTypedArray())

    private fun shown(body: (MainActivity) -> Unit) = ActivityScenario.launch(MainActivity::class.java).use { it.onActivity(body) }

    private fun settings(activity: MainActivity): List<String> {
        MainActivity::class.java.getDeclaredField("activeTab").apply { isAccessible = true }.set(activity, MainActivity.Tab.SETTINGS)
        call(activity, "renderContent")
        return texts(activity.window.decorView)
    }

    @Suppress("UNCHECKED_CAST")
    private fun dialogs(activity: MainActivity) =
        MainActivity::class.java.getDeclaredField("openDialogs").apply { isAccessible = true }.get(activity) as Set<AlertDialog>

    private fun challenge() = MfaChallenge(
        challengeId = "c1", matchDigits = "42", decoyDigits = listOf("17"), serverUrl = paired.serverUrl, purpose = "login",
        expiresAtEpochMs = System.currentTimeMillis() + 60_000, pairingId = paired.id, deviceId = paired.deviceId,
    )

    // --- notifications

    @Test fun notificationsAreAskedForWhenThePairingEnds() {
        shown { activity ->
            assertEquals(0, asked)
            NotificationAccess.mayAsk = { true }
            call(activity, "onPaired", PairedAccount::class.java to paired)
            assertEquals(1, asked)
            call(activity, "onPaired", PairedAccount::class.java to paired) // pairing again after a "no" doesn't nag
            assertEquals(1, asked)
        }
    }

    @Test fun notificationsAreAskedForAfterAnUnclearPairingOnceItsTextIsRead() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                NotificationAccess.mayAsk = { true }
                call(activity, "onPairingUnclear", String::class.java to "Timed out.")
                assertEquals(0, asked)
                dialogs(activity).single().getButton(AlertDialog.BUTTON_POSITIVE).performClick()
            }
            InstrumentationRegistry.getInstrumentation().waitForIdleSync() // AlertDialog posts its listeners
            assertEquals(1, asked)
        }
    }

    @Test fun anEarlierPairingAsksAtTheStartAndAnUnpairedPhoneNever() {
        NotificationAccess.mayAsk = { true }
        shown { assertEquals(1, asked) }
        PairingStore(context).clear()
        shown { assertEquals(1, asked) }
    }

    @Test fun settingsSaysThatNotificationsAreOff() {
        val title = context.getString(R.string.notifications_off_title)
        shown { assertFalse(title in settings(it)) }
        NotificationAccess.shown = { false }
        unlock() // closing a window locks the app
        shown { activity ->
            val texts = settings(activity)
            assertTrue(texts.toString(), title in texts && context.getString(R.string.notifications_allow) in texts)
        }
        PairingStore(context).clear()
        unlock()
        shown { activity ->
            context.getSharedPreferences("app_lock", Context.MODE_PRIVATE).edit().putBoolean("local_use", true).commit()
            val texts = settings(activity)
            assertTrue(texts.toString(), "Appearance" in texts && title !in texts)
        } // no server can ask an unpaired phone
    }

    // --- push address

    @Test fun everyAccountCanReconnectAtAnyTime() {
        PairingStore(context).save(PairedAccount("https://b.example", "dev-b", "Fixture", userId = "ub", id = "p2"))
        shown { activity ->
            val texts = settings(activity)
            assertEquals(texts.toString(), 2, texts.count { it == context.getString(R.string.push_reconnect) })
        }
    }

    @Test fun anAddressThatChangedUnheardIsNoticedAtTheNextStart() {
        assumeTrue("no FCM in this build", BuildConfig.HAS_FCM)
        val push = PushStore(context)
        push.markRegistered(paired.id, PushCredential(PushCredential.FCM, "old"))
        fun startsWith(token: String): Boolean {
            unlock() // closing a window locks the app
            MainActivity.liveFcmCredential = { Result.success(PushCredential(PushCredential.FCM, token)) }
            ActivityScenario.launch(MainActivity::class.java).use { scenario ->
                val deadline = android.os.SystemClock.elapsedRealtime() + 3_000
                while (!push.refreshPending(paired.id) && android.os.SystemClock.elapsedRealtime() < deadline) android.os.SystemClock.sleep(50)
                if (push.refreshPending(paired.id)) {
                    InstrumentationRegistry.getInstrumentation().waitForIdleSync()
                    scenario.onActivity { assertTrue("Reconnect" in texts(it.window.decorView)) }
                }
            }
            return push.refreshPending(paired.id)
        }
        assertFalse(startsWith("old"))
        assertTrue(startsWith("new"))
    }

    // --- lock screen

    private fun lockedWithPinAndRequest(body: (MainActivity) -> Unit) {
        AppLockManager.setupPin(context, "849204")
        AppLockManager.lock()
        MfaPushChallengeStore(context).save(challenge())
        shown(body)
    }

    @Test fun theLockScreenShowsTheRequestAndThePin() = lockedWithPinAndRequest { activity ->
        val all = views(activity.window.decorView)
        val texts = texts(activity.window.decorView)
        assertTrue(texts.toString(), listOf("Approve request", "Deny request", "Unlock with PIN").all { it in texts })
        assertTrue(all.any { it is EditText && it.hint?.toString() == "Enter PIN" })
        assertTrue(texts.indexOf("Deny request") < texts.indexOf("Unlock with PIN"))
    }

    @Test fun everythingOnTheLockScreenCanBeScrolledTo() = LargeFontNarrowScreen().use {
        lockedWithPinAndRequest { activity ->
            for (label in listOf("Approve request", "Deny request", "Unlock with PIN")) {
                val target = button(activity.window.decorView, label)
                val scroll = generateSequence(target.parent) { it.parent }.filterIsInstance<ScrollView>().firstOrNull()
                assertNotNull("$label can't be scrolled to", scroll)
            }
        }
    }

    @Test fun theLockScreenEndsAboveTheKeyboard() = lockedWithPinAndRequest { activity ->
        val root = (activity.findViewById<ViewGroup>(android.R.id.content)).getChildAt(0)
        val keyboard = WindowInsetsCompat.Builder().setInsets(WindowInsetsCompat.Type.ime(), Insets.of(0, 0, 0, 900)).build()
        ViewCompat.dispatchApplyWindowInsets(root, keyboard)
        assertTrue("${root.paddingBottom}", root.paddingBottom >= 900)
    }

    @Test fun aRequestThatEndedElsewhereLeavesTheScreen() = lockedWithPinAndRequest { activity ->
        val answered = MfaResponseResult::class.java to MfaResponseResult.Error("no network")
        call(activity, "onAnswerResult", answered, MfaChallenge::class.java to challenge())
        assertTrue("Approve request" in texts(activity.window.decorView)) // it may still be open
        call(activity, "onAnswerResult", answered.first to MfaResponseResult.Ended, MfaChallenge::class.java to challenge())
        val texts = texts(activity.window.decorView)
        assertFalse("Approve request" in texts)
        assertTrue(context.getString(R.string.unlock_your_vault) in texts)
        assertNull(MfaPushChallengeStore(context).load(paired.id))
    }

    // --- unpair

    private fun revoked(activity: MainActivity, outcome: DeviceRevokeClient.Outcome) = call(
        activity, "onRevokeAnswer",
        DeviceRevokeClient.Outcome::class.java to outcome, PairedAccount::class.java to paired,
        String::class.java to DeviceSigningKey.existingPublicKeyBase64(paired.keyId),
    )

    @Test fun anUnpairTheServerDidNotConfirmKeepsThePairingUntilThePersonDecides() {
        makeTestDeviceKey(paired.keyId)
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            for ((outcome, text) in listOf(
                DeviceRevokeClient.Outcome.CLOCK_WRONG to R.string.unpair_clock_wrong,
                DeviceRevokeClient.Outcome.FAILED to R.string.unpair_unanswered,
            )) {
                scenario.onActivity { activity ->
                    revoked(activity, outcome)
                    val texts = texts(dialogs(activity).single().window!!.decorView)
                    assertTrue(texts.toString(), texts.any { context.branded(text) in it && context.branded(R.string.unpair_here_only) in it })
                    dialogs(activity).single().getButton(AlertDialog.BUTTON_NEGATIVE).performClick()
                }
                InstrumentationRegistry.getInstrumentation().waitForIdleSync()
                assertEquals(listOf(paired), PairingStore(context).accounts())
                assertNotNull(DeviceSigningKey.existingPublicKeyBase64(paired.keyId))
            }
            scenario.onActivity { activity ->
                revoked(activity, DeviceRevokeClient.Outcome.FAILED)
                dialogs(activity).single().getButton(AlertDialog.BUTTON_POSITIVE).performClick()
            }
            InstrumentationRegistry.getInstrumentation().waitForIdleSync()
        }
        assertEquals(emptyList<PairedAccount>(), PairingStore(context).accounts())
        assertNull(DeviceSigningKey.existingPublicKeyBase64(paired.keyId))
    }

    @Test fun aConfirmedUnpairNeedsNoSecondQuestion() {
        makeTestDeviceKey(paired.keyId)
        shown { activity ->
            revoked(activity, DeviceRevokeClient.Outcome.REVOKED)
            assertTrue(dialogs(activity).isEmpty())
        }
        assertEquals(emptyList<PairedAccount>(), PairingStore(context).accounts())
    }

    // --- other apps' windows

    @Test fun noOtherAppsWindowCoversOurs() {
        fun hidesOverlays(window: android.view.Window) = "HIDE_NON_SYSTEM_OVERLAY_WINDOWS" in window.attributes.toString()
        shown { activity ->
            assertTrue(activity.window.attributes.toString(), hidesOverlays(activity.window))
            call(activity, "confirmReset")
            assertTrue(hidesOverlays(dialogs(activity).single().window!!))
        }
    }
}
