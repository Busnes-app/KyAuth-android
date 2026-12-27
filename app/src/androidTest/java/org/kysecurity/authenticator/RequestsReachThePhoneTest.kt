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
import org.kysecurity.authenticator.mfa.IncomingPush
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

    /** Opens a keyboard over the lower half of the screen and checks that the number and both answers stay above it. */
    private fun answersStayAboveTheKeyboard() = ActivityScenario.launch(MainActivity::class.java).use { scenario ->
        fun keyboard(activity: MainActivity, height: Int) = ViewCompat.dispatchApplyWindowInsets(
            activity.findViewById<ViewGroup>(android.R.id.content).getChildAt(0),
            WindowInsetsCompat.Builder().setInsets(WindowInsetsCompat.Type.ime(), Insets.of(0, 0, 0, height)).build(),
        )
        fun bar(activity: MainActivity) =
            views(activity.window.decorView).filterIsInstance<TextView>().firstOrNull { it.text.toString() == context.getString(R.string.tab_settings) }
        // The emulator's own keyboard stays away.
        scenario.onActivity {
            val noKeyboard = android.view.WindowManager.LayoutParams.FLAG_ALT_FOCUSABLE_IM
            it.window.setFlags(noKeyboard, noKeyboard)
        }
        // Its last insets may still arrive after these, so these are sent again until layout and scrolling have followed them.
        val deadline = android.os.SystemClock.elapsedRealtime() + 5_000
        var covered = listOf("not laid out yet")
        while (covered.isNotEmpty() && android.os.SystemClock.elapsedRealtime() < deadline) {
            scenario.onActivity { keyboard(it, it.window.decorView.height / 2) }
            android.os.SystemClock.sleep(100)
            scenario.onActivity { activity ->
                val root = activity.window.decorView
                val number = views(root).filterIsInstance<EditText>().single { it.hint?.toString() == "00" }
                val wanted = mapOf("number" to number, "approve" to button(root, "Approve request"), "deny" to button(root, "Deny request"))
                covered = wanted.filterValues { view ->
                    val seen = android.graphics.Rect()
                    !view.getGlobalVisibleRect(seen) || seen.height() < view.height || seen.bottom > root.height - root.height / 2
                }.keys.toList() + listOfNotNull("bottom bar still shown".takeIf { bar(activity)?.isShown == true })
            }
        }
        assertEquals(emptyList<String>(), covered)
        scenario.onActivity { activity ->
            keyboard(activity, 0)
            assertTrue("the bottom bar did not come back", bar(activity)?.isShown != false)
        }
    }

    @Test fun theAnswersStayAboveTheKeyboardInTheVault() {
        MfaPushChallengeStore(context).save(challenge())
        answersStayAboveTheKeyboard()
    }

    @Test fun theAnswersStayAboveTheKeyboardOnTheLockScreen() {
        AppLockManager.setupPin(context, "849204")
        AppLockManager.lock()
        MfaPushChallengeStore(context).save(challenge())
        answersStayAboveTheKeyboard()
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

    @Test fun onlyAccessibilityToolsReadTheRequestAndThePin() {
        assumeTrue(android.os.Build.VERSION.SDK_INT >= 34)
        lockedWithPinAndRequest { activity ->
            val root = activity.window.decorView
            for (label in listOf("Approve request", "Deny request")) assertTrue(label, button(root, label).isAccessibilityDataSensitive)
            assertTrue(views(root).filterIsInstance<EditText>().let { it.size == 2 && it.all(View::isAccessibilityDataSensitive) })
        }
    }

    // --- this phone's clock

    private fun push(expiresInMs: Long, vararg other: Pair<String, String>) = mapOf(
        "type" to "mfa_challenge", "challengeId" to "c1", "deviceId" to paired.deviceId, "deviceUserId" to "ua", "purpose" to "login",
        "expiresAtEpochMs" to (System.currentTimeMillis() + expiresInMs).toString(),
    ) + other

    @Test fun aRequestTheClockSpeaksAgainstIsExplained() {
        if (android.os.Build.VERSION.SDK_INT >= 33) InstrumentationRegistry.getInstrumentation().uiAutomation
            .grantRuntimePermission(context.packageName, android.Manifest.permission.POST_NOTIFICATIONS)
        val notifications = context.getSystemService(android.app.NotificationManager::class.java)
        val requests = MfaPushChallengeStore(context)
        val title = context.getString(R.string.clock_notice_title)
        fun notified(): Boolean {
            val until = android.os.SystemClock.elapsedRealtime() + 3_000
            while (notifications.activeNotifications.none { it.id == IncomingPush.CLOCK_NOTIFICATION_ID }) {
                if (android.os.SystemClock.elapsedRealtime() > until) return false
                android.os.SystemClock.sleep(50)
            }
            return true
        }
        for (expiresInMs in listOf(-1_000L, 11 * 60_000L)) {
            notifications.cancelAll()
            requests.clearAll()
            IncomingPush.handle(context, push(expiresInMs), paired)
            assertNull(requests.load(paired.id))
            assertTrue(requests.clockNotice)
            assertTrue(notified())
        }
        fun gone(): Boolean {
            val until = android.os.SystemClock.elapsedRealtime() + 3_000
            while (notifications.activeNotifications.any { it.id == IncomingPush.CLOCK_NOTIFICATION_ID }) {
                if (android.os.SystemClock.elapsedRealtime() > until) return false
                android.os.SystemClock.sleep(50)
            }
            return true
        }
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                assertTrue(title in texts(activity.window.decorView))
                assertTrue(title in settings(activity))
                button(activity.window.decorView, context.getString(R.string.clock_notice_close)).performClick()
            }
            InstrumentationRegistry.getInstrumentation().waitForIdleSync()
            scenario.onActivity { assertFalse(title in texts(it.window.decorView)) }
            assertTrue(gone())
        }
        IncomingPush.handle(context, push(-1_000), paired)
        assertTrue(notified())
        lockedWithPinAndRequestAfterNotice(title)
        assertTrue(gone())
        // A push that is wrong in anything else stays silent.
        requests.clearAll()
        IncomingPush.handle(context, push(-1_000, "deviceId" to "someone else"), paired)
        assertFalse(requests.clockNotice)
    }

    /** The lock screen says it too, and the next request that can be shown ends it. */
    private fun lockedWithPinAndRequestAfterNotice(title: String) {
        AppLockManager.lock()
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { assertTrue(title in texts(it.window.decorView)) }
            IncomingPush.handle(context, push(60_000), paired)
            InstrumentationRegistry.getInstrumentation().waitForIdleSync()
            scenario.onActivity {
                val texts = texts(it.window.decorView)
                assertTrue(texts.toString(), title !in texts && "Approve request" in texts)
            }
        }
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
                DeviceRevokeClient.Outcome.KEY_REFUSED to R.string.unpair_key_refused,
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
        assertNull(DeviceSigningKey.existingPublicKeyBase64(paired.keyId))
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
