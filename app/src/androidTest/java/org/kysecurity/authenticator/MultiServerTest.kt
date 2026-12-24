package org.kysecurity.authenticator

import android.content.Context
import android.content.DialogInterface
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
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
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.authenticator.mfa.IncomingPush
import org.kysecurity.authenticator.mfa.MfaChallenge
import org.kysecurity.authenticator.mfa.MfaPushChallengeStore
import org.kysecurity.authenticator.pairing.DeviceRevokeClient
import org.kysecurity.authenticator.pairing.DeviceKeyGone
import org.kysecurity.authenticator.pairing.DeviceSigningKey
import org.kysecurity.authenticator.pairing.PairedAccount
import org.kysecurity.authenticator.pairing.PairingCheck
import org.kysecurity.authenticator.pairing.PairingStore
import org.kysecurity.authenticator.pairing.PendingPairing
import org.kysecurity.authenticator.pairing.PushCredential
import org.kysecurity.authenticator.pairing.PushStore
import org.kysecurity.authenticator.pairing.QrPairing
import org.kysecurity.authenticator.pairing.makeTestDeviceKey
import org.kysecurity.authenticator.pairing.withFailingKeyStore
import org.kysecurity.authenticator.security.AppLockManager

/** Two paired servers in one KyAuth. Fake unlocked state; does not simulate biometric authentication. */
@RunWith(AndroidJUnit4::class)
class MultiServerTest {
    @get:org.junit.Rule val showOverKeyguard = ShowOverKeyguard()

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val a = PairedAccount("https://a.example", "dev-a", "Fixture", username = "alice", userId = "ua")
    private val b = PairedAccount("https://b.example:8443", "dev-b", "Fixture", username = "bob", userId = "ub", id = "p2")

    @Before fun setup() {
        PairingStore(context).save(a)
        PairingStore(context).save(b)
        InstrumentationRegistry.getInstrumentation().runOnMainSync {
            for ((field, value) in mapOf("activeVaultKey" to ByteArray(32) { 9 }, "isUnlocked" to true)) {
                AppLockManager::class.java.getDeclaredField(field).apply { isAccessible = true }.set(AppLockManager, value)
            }
        }
    }

    @After fun cleanup() {
        AppLockManager.lock()
        MfaPushChallengeStore(context).clearAll()
        PairingStore(context).clear()
        context.getSharedPreferences("push", Context.MODE_PRIVATE).edit().clear().commit()
    }

    private fun texts(view: View): List<String> = buildList {
        if (view is TextView) add(view.text.toString())
        if (view is ViewGroup) for (i in 0 until view.childCount) addAll(texts(view.getChildAt(i)))
    }

    private fun call(activity: MainActivity, name: String, vararg args: Pair<Class<*>, Any?>): Any? =
        MainActivity::class.java.getDeclaredMethod(name, *args.map { it.first }.toTypedArray())
            .apply { isAccessible = true }.invoke(activity, *args.map { it.second }.toTypedArray())

    private fun challenge(paired: PairedAccount, id: String, expiresInMs: Long) = MfaChallenge(
        challengeId = id, matchDigits = "42", decoyDigits = listOf("17"), serverUrl = paired.serverUrl,
        purpose = "login", expiresAtEpochMs = System.currentTimeMillis() + expiresInMs, pairingId = paired.id, deviceId = paired.deviceId,
    )

    private fun shown(body: (MainActivity, List<String>) -> Unit) = ActivityScenario.launch(MainActivity::class.java).use { scenario ->
        scenario.onActivity { body(it, texts(it.window.decorView)) }
    }

    @Test fun aRequestToTheSecondServerShowsWithItsServerAndAccount() {
        MfaPushChallengeStore(context).save(challenge(b, "cb", 60_000))
        shown { _, texts ->
            assertTrue(texts.toString(), texts.any { "Server: b.example:8443" in it && "Account: bob" in it })
        }
    }

    @Test fun theRequestThatExpiresFirstShowsFirst() {
        MfaPushChallengeStore(context).save(challenge(a, "ca", 120_000))
        MfaPushChallengeStore(context).save(challenge(b, "cb", 30_000))
        shown { _, texts -> assertTrue(texts.toString(), texts.any { "Server: b.example:8443" in it }) }
    }

    @Test fun settingsListsEveryServerAndAddsAnother() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                MainActivity::class.java.getDeclaredField("activeTab").apply { isAccessible = true }.set(activity, MainActivity.Tab.SETTINGS)
                call(activity, "renderContent")
                val texts = texts(activity.window.decorView)
                assertTrue(texts.toString(), "a.example" in texts && "b.example:8443" in texts)
                assertTrue(texts.toString(), "Add ${BuildConfig.IDENTITY_NAME} server" in texts)
                call(activity, "requestPairing")
                assertEquals(false, call(activity, "showsVault")) // the pairing screen, while paired
                activity.onBackPressedDispatcher.onBackPressed()
                assertEquals(true, call(activity, "showsVault"))
                assertEquals(2, PairingStore(context).accounts().size)
            }
        }
    }

    private fun askToUnpairHereOnly(activity: MainActivity) = call(
        activity, "confirmUnpairHereOnly",
        DeviceRevokeClient.Outcome::class.java to DeviceRevokeClient.Outcome.FAILED,
        PairedAccount::class.java to b, String::class.java to null,
    )

    private fun setUnlocked(value: Boolean) =
        AppLockManager::class.java.getDeclaredField("isUnlocked").apply { isAccessible = true }.set(AppLockManager, value)

    @Test fun removingAPairingTheServerKeepsNeedsTheUnlockedApp() {
        pending(b.serverUrl, b.id, "ub")
        val attempts = PairingStore(context).pending(b.id)
        val askUnchecked = { activity: MainActivity ->
            call(
                activity, "confirmUnpairUnchecked",
                PairedAccount::class.java to b, List::class.java to attempts, PairingCheck.Outcome::class.java to PairingCheck.Outcome.Unclear,
            )
        }
        val idle = InstrumentationRegistry.getInstrumentation()::waitForIdleSync // a dialog acts and closes in later messages
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            for (ask in listOf(::askToUnpairHereOnly, askUnchecked)) {
                scenario.onActivity {
                    setUnlocked(false) // the answer came after the app was locked
                    ask(it)
                    assertEquals(0, dialogs(it).size)
                    setUnlocked(true)
                    ask(it)
                    setUnlocked(false)
                    lastDialog(it).getButton(DialogInterface.BUTTON_POSITIVE).performClick()
                }
                idle()
                assertEquals(listOf(a, b), PairingStore(context).accounts())
                scenario.onActivity { assertEquals(0, dialogs(it).size) }
            }
            // The same tap in the unlocked app removes it.
            scenario.onActivity {
                PairingStore(context).dropPending(attempts.map { pending -> pending.keyId })
                setUnlocked(true)
                askToUnpairHereOnly(it)
                lastDialog(it).getButton(DialogInterface.BUTTON_POSITIVE).performClick()
            }
            idle()
            assertEquals(listOf(a), PairingStore(context).accounts())
        }
    }

    @Test fun anUnpairTheAppWasStoppedInEndsAtTheNextStart() {
        val keyed = b.copy(repairedKeyId = "multi-server-test-stopped")
        PairingStore(context).save(keyed)
        makeTestDeviceKey(keyed.keyId)
        try {
            PushStore(context).newFcmKeys(b.id)
            PushStore(context).newFcmKeys(a.id)
            PairingStore(context).remove(b.id)
            assertNotNull(DeviceSigningKey.existingPublicKeyBase64(keyed.keyId)) // stopped right here
            shown { _, _ -> }
            assertNull(DeviceSigningKey.existingPublicKeyBase64(keyed.keyId))
            assertNull(PushStore(context).fcmKeys(b.id))
            assertNotNull(PushStore(context).fcmKeys(a.id))
            assertEquals(listOf(a), PairingStore(context).accounts())
        } finally {
            DeviceSigningKey.deleteKey(keyed.keyId)
        }
    }

    @Test fun anExpiredRequestLeavesANewerOneStored() {
        shown { activity, _ ->
            MfaPushChallengeStore(context).save(challenge(b, "newer", 60_000))
            MainActivity::class.java.getDeclaredField("pendingChallenge").apply { isAccessible = true }.set(activity, challenge(b, "older", -1))
            call(activity, "renderContent")
            assertEquals("newer", MfaPushChallengeStore(context).load(b.id)?.challengeId)
        }
    }

    @Test fun thePinSwitchGoesBackOnWhenOnlyThePinOpensTheCodes() {
        org.junit.Assume.assumeFalse(context.getSystemService(android.app.KeyguardManager::class.java).isDeviceSecure)
        AppLockManager.setupPin(context, "849204")
        try {
            shown { activity, _ ->
                open(activity, MainActivity.Tab.SETTINGS)
                fun switch(view: View): android.widget.Switch? = view as? android.widget.Switch
                    ?: (view as? ViewGroup)?.let { group -> (0 until group.childCount).firstNotNullOfOrNull { switch(group.getChildAt(it)) } }
                switch(activity.window.decorView)!!.isChecked = false
                assertTrue(switch(activity.window.decorView)!!.isChecked)
                val texts = texts(lastDialog(activity).window!!.decorView)
                assertTrue(texts.toString(), "PIN stays on" in texts && texts.any { "screen lock" in it })
            }
            assertTrue(AppLockManager.isPinEnabled(context))
        } finally {
            context.getSharedPreferences("app_lock", Context.MODE_PRIVATE).edit().clear().commit()
        }
    }

    @Test fun aLateUnpairAnswerKeepsAPairingReplacedMeanwhile() {
        PairingStore(context).save(b.copy(repairedKeyId = "k2")) // re-paired: the same id and device id, another key
        shown { activity, _ ->
            call(
                activity, "finishUnpair",
                DeviceRevokeClient.Outcome::class.java to DeviceRevokeClient.Outcome.REVOKED,
                PairedAccount::class.java to b, String::class.java to null,
            )
        }
        assertEquals(listOf(a.keyId, "k2"), PairingStore(context).accounts().map { it.keyId })
    }

    private fun pending(url: String, id: String, userId: String) =
        PendingPairing(id, "pending-$userId", url, userId, username = "carol", deviceName = "Fixture").also(PairingStore(context)::addPending)

    @Test fun aRequestOfARemovedPendingPairingIsNeverShownUnderAnother() {
        val requests = MfaPushChallengeStore(context)
        val attempt = pending(b.serverUrl, b.id, "uc")
        PairingStore(context).learnDeviceId(b.id, "uc", "dev-c")
        requests.save(challenge(b, "cc", 60_000).copy(deviceId = "dev-c"))
        shown { activity, texts ->
            assertTrue(texts.toString(), "Approve request" in texts)
            call(activity, "removePending", String::class.java to b.id, List::class.java to listOf(attempt.keyId))
            assertFalse("Approve request" in texts(activity.window.decorView))
            assertNull(requests.load(b.id))
            // Nor can the card of an old window answer it with the other pairing.
            requests.save(challenge(b, "cc", 60_000).copy(deviceId = "dev-c"))
            call(
                activity, "respondToChallenge",
                MfaChallenge::class.java to challenge(b, "cc", 60_000).copy(deviceId = "dev-c"), PairedAccount::class.java to b,
                Boolean::class.javaPrimitiveType!! to true, String::class.java to "42",
            )
            assertNull(requests.load(b.id))
        }
        assertEquals(listOf(a, b), PairingStore(context).accounts())
    }

    @Test fun aCheckGoesOnInTheWindowThatReplacedItsOwn() {
        pending(b.serverUrl, b.id, "ub") // no push address, so the check ends without a prompt or a request
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            lateinit var old: MainActivity
            scenario.onActivity { old = it }
            scenario.recreate()
            scenario.onActivity { present ->
                assertTrue(old !== present && old.isDestroyed)
                val answered = mutableListOf<Pair<MainActivity, PairingCheck.Outcome>>()
                val then: MainActivity.(PairingCheck.Outcome) -> Unit = { answered += this to it }
                val questions = PairingCheck(PairingStore(context), PushStore(context)).questions(b.id, b.deviceId)
                assertEquals(2, questions.size)
                call(old, "checkPairing", List::class.java to questions, Function2::class.java to then)
                assertEquals(1, answered.size)
                assertTrue(answered.single().first === present)
                assertEquals(PairingCheck.Outcome.Unclear, answered.single().second)
            }
        }
    }

    @Suppress("UNCHECKED_CAST")
    private fun dialogs(activity: MainActivity) =
        MainActivity::class.java.getDeclaredField("openDialogs").apply { isAccessible = true }.get(activity) as Set<AlertDialog>

    private fun lastDialog(activity: MainActivity): AlertDialog = dialogs(activity).last()

    @Test fun unpairingAfterAnUnclearCheckSaysThatEitherPairingMayWork() {
        pending(b.serverUrl, b.id, "ub") // no push address, so the check ends as unclear without a prompt or a request
        shown { activity, _ ->
            call(activity, "unpairIdentity", PairedAccount::class.java to b)
            val texts = texts(lastDialog(activity).window!!.decorView)
            assertTrue(texts.toString(), texts.any { "not clear which pairing" in it && "The old or the new one may still work" in it })
            assertTrue(texts.toString(), "Unpair" in texts && texts.none { "neither" in it })
        }
        assertEquals(listOf(a, b), PairingStore(context).accounts())
        assertEquals(1, PairingStore(context).pending().size)
    }

    @Test fun eachEndOfACheckShowsItsOwnText() {
        pending(b.serverUrl, b.id, "ub")
        val attempts = PairingStore(context).pending(b.id) // as stored: with the device ID of the pairing it replaces
        assertEquals(1, attempts.size)
        shown { activity, _ ->
            fun assertShown(vararg expected: String) {
                val dialog = lastDialog(activity)
                val texts = texts(dialog.window!!.decorView)
                for (text in expected) assertTrue("$text: $texts", text in texts)
                dialog.dismiss()
            }
            for ((outcome, title, notice, unpair) in listOf(
                Shown(PairingCheck.Outcome.NotPaired(kept = true), "Not confirmed yet", R.string.check_not_paired_kept, R.string.unpair_refused),
                Shown(PairingCheck.Outcome.Unclear, "Not confirmed yet", R.string.check_unclear, R.string.unpair_unclear),
                Shown(PairingCheck.Outcome.ClockWrong, "Not confirmed yet", R.string.check_clock_wrong, R.string.unpair_unclear),
                Shown(PairingCheck.Outcome.KeyGone, "Not confirmed yet", R.string.check_key_gone, R.string.unpair_unclear),
                Shown(PairingCheck.Outcome.NotPaired(kept = false), "Not paired", R.string.check_not_paired, null),
                Shown(PairingCheck.Outcome.NotPaired(kept = false, otherStays = true), "New pairing removed", R.string.check_not_paired_other, null),
            )) {
                call(activity, "showCheckOutcome", PairingCheck.Outcome::class.java to outcome)
                assertShown(title, context.branded(notice))
                if (unpair == null) continue
                call(
                    activity, "confirmUnpairUnchecked",
                    PairedAccount::class.java to b, List::class.java to attempts, PairingCheck.Outcome::class.java to outcome,
                )
                assertShown("Unpair Device", context.branded(unpair))
            }
        }
    }

    private data class Shown(val outcome: PairingCheck.Outcome, val title: String, val notice: Int, val unpair: Int?)

    @Test fun replacingAnotherPersonIsAskedAndCancelChangesNothing() {
        shown { activity, _ ->
            fun ask(userId: String): AlertDialog {
                call(activity, "showPairingConfirmation", QrPairing::class.java to QrPairing(b.serverUrl, pinCode = "123456", userId = userId))
                return lastDialog(activity)
            }
            val before = PairingStore(context).state()
            val dialog = ask("uc")
            val texts = texts(dialog.window!!.decorView)
            assertTrue(texts.toString(), texts.any { "Pairing replaces bob (user ID ub)" in it && "recovery code first" in it })
            assertTrue(texts.toString(), "Replace" in texts && "Pair" !in texts)
            val cancel = dialog.getButton(DialogInterface.BUTTON_NEGATIVE)
            assertTrue(cancel.isFocused || cancel.isInTouchMode)
            cancel.performClick()
            assertEquals(before, PairingStore(context).state())
            assertFalse(PairingStore(context).stagedElsewhere(b.id, a.serverUrl)) // nothing was prepared either
            // The same person only gets the usual question.
            val same = texts(ask("ub").window!!.decorView)
            assertTrue(same.toString(), "Pair" in same && same.none { "recovery code" in it })
        }
    }

    private fun open(activity: MainActivity, tab: MainActivity.Tab): List<String> {
        MainActivity::class.java.getDeclaredField("activeTab").apply { isAccessible = true }.set(activity, tab)
        call(activity, "renderContent")
        return texts(activity.window.decorView)
    }

    @Test fun anUnconfirmedRePairIsToldUntilItIsSettled() {
        pending(b.serverUrl, b.id, "ub")
        shown { activity, _ ->
            for (tab in MainActivity.Tab.entries) {
                val texts = open(activity, tab)
                assertEquals(texts.toString(), 1, texts.count { "both are kept" in it && "b.example:8443, user ID ub" in it })
                assertTrue(texts.toString(), "Check again" in texts && "Remove unconfirmed pairing" in texts)
            }
            PairingStore(context).save(b.copy(repairedKeyId = "k2")) // a later re-pair succeeded
            assertFalse("Not confirmed yet" in open(activity, MainActivity.Tab.VAULT))
        }
        assertEquals(2, PairingStore(context).accounts().size)
    }

    @Test fun anotherAccountsRequestMakesItsPendingPairingCheckable() {
        pending(b.serverUrl, b.id, "uc") // the same server, another account: its device ID is unknown
        fun request(userId: String) = mapOf(
            "deviceId" to "dev-c", "deviceUserId" to userId, "challengeId" to "cc", "purpose" to "login", "matchDigits" to "42",
            "username" to "carol", "expiresAtEpochMs" to (System.currentTimeMillis() + 60_000).toString(),
        )
        shown { activity, _ ->
            assertFalse("Check again" in open(activity, MainActivity.Tab.VAULT))
            IncomingPush.handleUnifiedPush(context, request("someone else"), b.id)
            assertNull(PairingStore(context).pending().single().deviceId)
            assertNull(MfaPushChallengeStore(context).load(b.id))
            IncomingPush.handleUnifiedPush(context, request("uc"), b.id)
            assertEquals("dev-c", PairingStore(context).pending().single().deviceId)
            call(activity, "loadPendingPushChallenge")
            val texts = open(activity, MainActivity.Tab.VAULT)
            assertTrue(texts.toString(), "Check again" in texts && texts.any { "Account: carol" in it })
            assertEquals(listOf(a, b), PairingStore(context).accounts()) // still paired as before
        }
    }

    @Test fun aPendingPairingIsRemovedWithoutTheStoredOne() {
        val attempt = pending(b.serverUrl, b.id, "ub")
        makeTestDeviceKey(attempt.keyId)
        shown { activity, _ ->
            call(activity, "removePending", String::class.java to attempt.id, List::class.java to listOf(attempt.keyId))
            assertFalse("Not confirmed yet" in texts(activity.window.decorView))
        }
        assertNull(DeviceSigningKey.existingPublicKeyBase64(attempt.keyId))
        assertEquals(listOf(a, b), PairingStore(context).accounts())
        assertEquals(emptyList<PendingPairing>(), PairingStore(context).pending())
    }

    @Test fun unpairingTheLastServerKeepsAnotherServersPendingPairing() {
        PairingStore(context).remove(a.id)
        val attempt = pending("https://c.example", PairingStore(context).idFor("https://c.example"), "uc")
        makeTestDeviceKey(attempt.keyId)
        try {
            shown { activity, _ ->
                call(
                    activity, "finishUnpair",
                    DeviceRevokeClient.Outcome::class.java to DeviceRevokeClient.Outcome.FAILED,
                    PairedAccount::class.java to b, String::class.java to null,
                )
                assertEquals(true, call(activity, "showsVault"))
                assertTrue("Not confirmed yet" in open(activity, MainActivity.Tab.VAULT))
            }
            assertEquals(emptyList<PairedAccount>(), PairingStore(context).accounts())
            assertEquals(listOf(attempt), PairingStore(context).pending())
            assertNotNull(DeviceSigningKey.existingPublicKeyBase64(attempt.keyId))
        } finally {
            DeviceSigningKey.deleteKey(attempt.keyId)
        }
    }

    @Test fun unpairingDeletesAKeyAnEarlierDeletionMissed() {
        shown { activity, _ ->
            // Left after the start's own cleanup, as by a re-pair whose old key could not be deleted.
            val missed = PairingStore(context).stageKey(b.id)
            try {
                makeTestDeviceKey(missed)
                assertNotNull(DeviceSigningKey.existingPublicKeyBase64(missed))
                call(
                    activity, "finishUnpair",
                    DeviceRevokeClient.Outcome::class.java to DeviceRevokeClient.Outcome.FAILED,
                    PairedAccount::class.java to b, String::class.java to null,
                )
                assertNull(DeviceSigningKey.existingPublicKeyBase64(missed))
            } finally {
                DeviceSigningKey.deleteKey(missed)
            }
        }
    }

    @Test fun aKeystoreThatFailsKeepsThePairingAndTheRequest() {
        val keyed = b.copy(repairedKeyId = "multi-server-test")
        PairingStore(context).save(keyed)
        makeTestDeviceKey(keyed.keyId)
        try {
            val request = challenge(keyed, "cb", 60_000)
            MfaPushChallengeStore(context).save(request)
            val key = DeviceSigningKey.existingPublicKeyBase64(keyed.keyId)
            shown { activity, _ ->
                withFailingKeyStore {
                    call(activity, "unpairIdentity", PairedAccount::class.java to keyed)
                    // Also when it fails only once the server has answered.
                    call(
                        activity, "finishUnpair",
                        DeviceRevokeClient.Outcome::class.java to DeviceRevokeClient.Outcome.REVOKED,
                        PairedAccount::class.java to keyed, String::class.java to null,
                    )
                    call(
                        activity, "respondToChallenge",
                        MfaChallenge::class.java to request, PairedAccount::class.java to keyed,
                        Boolean::class.javaPrimitiveType!! to true, String::class.java to "42",
                    )
                }
                val said = listOf(IllegalStateException("keystore is down"), DeviceKeyGone()).map {
                    call(activity, "keyProblem", Throwable::class.java to it) as String
                }
                assertTrue(said.toString(), "Try again" in said[0] && "pair" !in said[0] && "pair it again" in said[1])
            }
            assertEquals(listOf(a, keyed), PairingStore(context).accounts())
            assertEquals(key, DeviceSigningKey.existingPublicKeyBase64(keyed.keyId))
            assertEquals("cb", MfaPushChallengeStore(context).load(keyed.id)?.challengeId)
        } finally {
            DeviceSigningKey.deleteKey(keyed.keyId)
        }
    }

    @Test fun aPairingWhoseKeyIsGoneCanStillBeUnpaired() {
        val keyless = b.copy(repairedKeyId = "multi-server-test-gone")
        PairingStore(context).save(keyless)
        shown { activity, _ -> call(activity, "unpairIdentity", PairedAccount::class.java to keyless) }
        assertEquals(listOf(a), PairingStore(context).accounts())
    }

    @Test fun unpairingOneServerKeepsTheOther() {
        val push = PushStore(context)
        val up = PushCredential(PushCredential.UNIFIED_PUSH, "https://push.example.net/a", "p256dh", "auth")
        push.markRegistered(a.id, up)
        push.markRegistered(b.id, up.copy(token = "https://push.example.net/b"))
        MfaPushChallengeStore(context).save(challenge(a, "ca", 60_000))
        MfaPushChallengeStore(context).save(challenge(b, "cb", 60_000))
        shown { activity, _ ->
            // No device key in this test, so the revoke's key check compares null with null.
            call(
                activity, "finishUnpair",
                DeviceRevokeClient.Outcome::class.java to DeviceRevokeClient.Outcome.FAILED,
                PairedAccount::class.java to b, String::class.java to null,
            )
        }
        assertEquals(listOf("dev-a"), PairingStore(context).accounts().map { it.deviceId })
        assertNull(PushStore(context).registered(b.id))
        assertNull(MfaPushChallengeStore(context).load(b.id))
        assertNotNull(PushStore(context).registered(a.id))
        assertEquals("ca", MfaPushChallengeStore(context).load(a.id)?.challengeId)
        assertFalse(PairingStore(context).stagedElsewhere(a.id, a.serverUrl))
    }
}
