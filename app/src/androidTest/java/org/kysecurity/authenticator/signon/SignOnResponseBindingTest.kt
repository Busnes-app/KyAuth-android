package org.kysecurity.authenticator.signon

import android.accounts.AccountAuthenticatorResponse
import android.accounts.AccountManager
import android.content.Context
import android.content.Intent
import android.os.Binder
import android.os.Parcel
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.math.BigInteger
import java.security.PublicKey
import java.security.Signature
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.authenticator.pairing.DeviceSigningKey
import org.kysecurity.authenticator.pairing.PairedAccount
import org.kysecurity.authenticator.pairing.PairingStore
import org.kysecurity.authenticator.pairing.makeTestDeviceKey
import org.kysecurity.authenticator.pairing.withFailingKeyStore

@RunWith(AndroidJUnit4::class)
class SignOnResponseBindingTest {
    /** Counts every call made on the response it backs. */
    private class Spy : Binder() {
        val calls = AtomicInteger()
        val called = CountDownLatch(1)
        @Volatile var error: Pair<Int, String?>? = null
        override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
            data.enforceInterface("android.accounts.IAccountAuthenticatorResponse")
            if (code == FIRST_CALL_TRANSACTION + 2) error = data.readInt() to data.readString() // onError
            calls.incrementAndGet()
            called.countDown()
            return true
        }

        fun response(): AccountAuthenticatorResponse {
            val parcel = Parcel.obtain()
            try {
                parcel.writeStrongBinder(this)
                parcel.setDataPosition(0)
                return AccountAuthenticatorResponse(parcel)
            } finally {
                parcel.recycle()
            }
        }
    }

    // A launch holding a live nonce cannot redirect the answer to a response it supplies.
    @Test
    fun answerGoesToTheBoundResponseNotTheExtra() {
        val bound = Spy()
        val injected = Spy()
        val request = SignOnRequest.Proceed(
            TrustedCaller("org.kysecurity.mail", "KyPost"), "kypost", "https://mail.example.com", null,
            PairedAccount("https://id.example.com", "d", "P", "alice", "u1", canSignOn = true),
        )
        val nonce = PendingSignOn.issue(SignOnHandoff(request, bound.response()))
        val context = ApplicationProvider.getApplicationContext<Context>()
        context.startActivity(
            Intent(context, SignOnActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                .putExtra(AccountManager.KEY_ACCOUNT_AUTHENTICATOR_RESPONSE, injected.response())
                .putExtra(SignOnActivity.EXTRA_REQUEST, nonce),
        )
        // The test install is unpaired, so the activity answers at once with "pair first".
        assertTrue(bound.called.await(10, TimeUnit.SECONDS))
        assertEquals(0, injected.calls.get())
    }

    private val asked = PairedAccount("https://id.example.com", "d", "P", "alice", "u1", canSignOn = true)

    private fun launchWhilePairedAs(stored: PairedAccount, body: (Spy) -> Unit) = openWhilePairedAs(stored) { spy, _, _ -> body(spy) }

    private fun openWhilePairedAs(stored: PairedAccount, body: (Spy, ActivityScenario<SignOnActivity>, SignOnRequest.Proceed) -> Unit) {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val request = SignOnRequest.Proceed(TrustedCaller("org.kysecurity.mail", "KyPost"), "kypost", "https://mail.example.com", null, asked)
        val spy = Spy()
        PairingStore(context).save(stored)
        try {
            val intent = Intent(context, SignOnActivity::class.java)
                .putExtra(SignOnActivity.EXTRA_REQUEST, PendingSignOn.issue(SignOnHandoff(request, spy.response())))
            ActivityScenario.launch<SignOnActivity>(intent).use { body(spy, it, request.copy(paired = stored)) }
        } finally {
            PairingStore(context).clear()
        }
    }

    @Test
    fun aRequestIsRefusedOnceItsPairingIsAnotherUsers() = launchWhilePairedAs(asked.copy(username = "bob", userId = "u2")) {
        assertTrue(it.called.await(10, TimeUnit.SECONDS))
    }

    @Test
    fun aRePairOfTheSameUserKeepsTheRequestOpen() = launchWhilePairedAs(asked.copy(deviceId = "d2", repairedKeyId = "k2")) {
        assertEquals(0, it.calls.get()) // the prompt is showing; closing it answers "cancelled"
    }

    @Test
    fun onlyAccessibilityToolsReachTheQuestion() {
        org.junit.Assume.assumeTrue(android.os.Build.VERSION.SDK_INT >= 34)
        openWhilePairedAs(asked) { _, scenario, _ ->
            scenario.onActivity { activity ->
                val content = activity.findViewById<android.view.ViewGroup>(android.R.id.content).getChildAt(0) as android.view.ViewGroup
                assertTrue((0 until content.childCount).all { content.getChildAt(it).isAccessibilityDataSensitive })
            }
        }
    }

    private fun call(activity: SignOnActivity, name: String, vararg args: Pair<Class<*>, Any?>): Any? =
        SignOnActivity::class.java.getDeclaredMethod(name, *args.map { it.first }.toTypedArray())
            .apply { isAccessible = true }.invoke(activity, *args.map { it.second }.toTypedArray())

    private fun approve(activity: SignOnActivity, request: SignOnRequest.Proceed) =
        call(activity, "approve", SignOnRequest.Proceed::class.java to request)

    private fun signedBy(jws: String, key: PublicKey): Boolean {
        val raw = Base64.getUrlDecoder().decode(jws.substringAfterLast('.'))
        fun integer(half: ByteArray) = BigInteger(1, half).toByteArray().let { byteArrayOf(2, it.size.toByte()) + it }
        val der = integer(raw.copyOfRange(0, 32)) + integer(raw.copyOfRange(32, 64))
        return Signature.getInstance("SHA256withECDSA").run {
            initVerify(key)
            update(jws.substringBeforeLast('.').toByteArray())
            verify(byteArrayOf(0x30, der.size.toByte()) + der)
        }
    }

    @Test
    fun afterARePairASignInIsSignedWithTheNewKey() {
        val old = makeTestDeviceKey(OLD)
        val new = makeTestDeviceKey(NEW)
        try {
            openWhilePairedAs(asked.copy(deviceId = "d2", repairedKeyId = NEW)) { spy, scenario, request ->
                scenario.onActivity { activity ->
                    val signature = call(activity, "signatureFor", SignOnRequest.Proceed::class.java to request) as Signature
                    val jws = call(activity, "assertion", SignOnRequest.Proceed::class.java to request, Signature::class.java to signature) as String
                    assertTrue(signedBy(jws, new.public))
                    assertFalse(signedBy(jws, old.public))
                }
                assertEquals(0, spy.calls.get())
            }
        } finally {
            DeviceSigningKey.deleteKey(OLD)
            DeviceSigningKey.deleteKey(NEW)
        }
    }

    @Test
    fun aRePairWhileTheSignInIsOpenAsksToStartAgainAndMakesNoKey() {
        makeTestDeviceKey(NEW)
        val before = asked.copy(repairedKeyId = OLD) // its key went when the re-pair was saved
        try {
            openWhilePairedAs(before) { spy, scenario, request ->
                PairingStore(ApplicationProvider.getApplicationContext<Context>()).save(before.copy(deviceId = "d2", repairedKeyId = NEW))
                scenario.onActivity { approve(it, request) }
                assertTrue(spy.called.await(10, TimeUnit.SECONDS))
                assertEquals(AccountManager.ERROR_CODE_BAD_REQUEST to "This phone was paired again. Start the sign-in again.", spy.error)
                assertNull(DeviceSigningKey.existingPublicKeyBase64(OLD))
            }
        } finally {
            DeviceSigningKey.deleteKey(OLD)
            DeviceSigningKey.deleteKey(NEW)
        }
    }

    /** The phone is paired again after the approval, or while the server redeems it: no token leaves. */
    @Test
    fun aReplacementDuringTheApprovalOrTheRedemptionHandsOverNoToken() {
        makeTestDeviceKey(OLD)
        val before = asked.copy(repairedKeyId = OLD)
        val token = TokenResult.Success("token")
        fun deliver(activity: SignOnActivity, request: SignOnRequest.Proceed) =
            call(activity, "deliver", TokenResult.Success::class.java to token, SignOnRequest.Proceed::class.java to request)
        try {
            for (after in listOf(
                before.copy(username = "bob", userId = "u2", deviceId = "d2", repairedKeyId = NEW),
                before.copy(repairedKeyId = NEW),
                null,
            )) for (redeeming in listOf(false, true)) {
                openWhilePairedAs(before) { spy, scenario, request ->
                    scenario.onActivity { activity ->
                        val signature = call(activity, "signatureFor", SignOnRequest.Proceed::class.java to request) as Signature
                        PairingStore(activity).run { if (after == null) remove(before.id) else save(after) }
                        if (redeeming) deliver(activity, request)
                        else call(activity, "signAndRedeem", SignOnRequest.Proceed::class.java to request, Signature::class.java to signature)
                    }
                    assertTrue(spy.called.await(10, TimeUnit.SECONDS))
                    assertEquals(AccountManager.ERROR_CODE_BAD_REQUEST to "This phone was paired again. Start the sign-in again.", spy.error)
                    assertEquals(1, spy.calls.get())
                }
            }
            openWhilePairedAs(before) { spy, scenario, request ->
                scenario.onActivity { deliver(it, request) }
                assertTrue(spy.called.await(10, TimeUnit.SECONDS))
                assertNull(spy.error) // unchanged: the token goes out
            }
        } finally {
            DeviceSigningKey.deleteKey(OLD)
            DeviceSigningKey.deleteKey(NEW)
        }
    }

    @Test
    fun aKeystoreThatFailsAsksToTryAgainAndAGoneKeyToPairAgain() {
        for ((failing, said) in listOf(true to "try again", false to "then pair it again.")) {
            openWhilePairedAs(asked.copy(repairedKeyId = OLD)) { spy, scenario, request ->
                scenario.onActivity { if (failing) withFailingKeyStore { approve(it, request) } else approve(it, request) }
                assertTrue(spy.called.await(10, TimeUnit.SECONDS))
                assertTrue(spy.error.toString(), spy.error!!.second!!.endsWith(said))
                assertNull(DeviceSigningKey.existingPublicKeyBase64(OLD))
                assertEquals(OLD, PairingStore(ApplicationProvider.getApplicationContext<Context>()).accounts().single().keyId)
            }
        }
    }

    private companion object {
        const val OLD = "sign-on-test-old"
        const val NEW = "sign-on-test-new"
    }
}
