package org.kysecurity.authenticator

import android.content.Context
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
import org.kysecurity.authenticator.mfa.MfaChallenge
import org.kysecurity.authenticator.mfa.MfaPushChallengeStore
import org.kysecurity.authenticator.pairing.DeviceRevokeClient
import org.kysecurity.authenticator.pairing.DeviceKeyGone
import org.kysecurity.authenticator.pairing.DeviceSigningKey
import org.kysecurity.authenticator.pairing.PairedAccount
import org.kysecurity.authenticator.pairing.PairingStore
import org.kysecurity.authenticator.pairing.PushCredential
import org.kysecurity.authenticator.pairing.PushStore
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
        purpose = "login", expiresAtEpochMs = System.currentTimeMillis() + expiresInMs, pairingId = paired.id,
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

    @Test fun anInterruptedRePairIsToldNextToItsPairing() {
        PairingStore(context).rePairSent(b.id)
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                fun notices() = texts(activity.window.decorView).filter { "may have stopped working" in it }
                assertTrue(notices().toString(), notices().single().contains("b.example:8443: "))
                MainActivity::class.java.getDeclaredField("activeTab").apply { isAccessible = true }.set(activity, MainActivity.Tab.SETTINGS)
                call(activity, "renderContent")
                assertEquals(1, notices().size)
                PairingStore(context).save(b.copy(repairedKeyId = "k2")) // a later re-pair succeeded
                call(activity, "renderContent")
                assertEquals(emptyList<String>(), notices())
            }
        }
        assertEquals(2, PairingStore(context).accounts().size)
    }

    @Test fun aFailedRePairIsToldUntilTheUserClosesItsMessage() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val closings = listOf<Pair<Boolean, (AlertDialog) -> Unit>>(
            true to { it.getButton(AlertDialog.BUTTON_POSITIVE).performClick() },
            true to { it.cancel() }, // Back
            false to { AppLockManager.lock() }, // last: it ends the unlocked state
        )
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            for ((byUser, close) in closings) {
                PairingStore(context).rePairSent(b.id)
                scenario.onActivity { activity ->
                    call(activity, "showRePairFailure", String::class.java to b.id, String::class.java to "timeout.")
                    val open = MainActivity::class.java.getDeclaredField("openDialogs").apply { isAccessible = true }.get(activity) as Collection<*>
                    val dialog = open.single() as AlertDialog
                    val said = texts(dialog.window!!.decorView)
                    assertTrue(said.toString(), said.any { "Pairing failed: timeout. Your existing pairing was kept." in it })
                    assertTrue(PairingStore(context).rePairUnconfirmed(b.id)) // on screen is not yet read
                    close(dialog)
                }
                instrumentation.waitForIdleSync()
                assertEquals(!byUser, PairingStore(context).rePairUnconfirmed(b.id))
            }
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
