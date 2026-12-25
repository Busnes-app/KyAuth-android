package org.kysecurity.authenticator.signon

import android.accounts.AccountAuthenticatorResponse
import android.accounts.AccountManager
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import java.net.URI
import java.security.Signature
import java.util.UUID
import org.kysecurity.authenticator.BuildConfig
import org.kysecurity.authenticator.R
import org.kysecurity.authenticator.ThemeManager
import org.kysecurity.authenticator.mfa.RequestCardText
import org.kysecurity.authenticator.pairing.DeviceKeyGone
import org.kysecurity.authenticator.pairing.DeviceSigningKey
import org.kysecurity.authenticator.pairing.PairingStore
import org.kysecurity.authenticator.parcelable
import org.kysecurity.authenticator.security.VaultUnlockPrompt
import org.kysecurity.authenticator.security.onlyForAccessibilityTools
import org.kysecurity.authenticator.security.secureWindow

/**
 * "App wants to sign in as alice". One biometric, one assertion, one token, delivered to the
 * caller through the authenticator response. Touches no vault key.
 */
class SignOnActivity : AppCompatActivity() {
    companion object {
        const val EXTRA_REQUEST = "request"
    }

    private var response: AccountAuthenticatorResponse? = null
    private var delivered = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        secureWindow(window)
        // A forged or replayed launch has no nonce: learn nothing, touch nothing. The extra's
        // response only ever hears this error; the token goes to the one bound to the nonce.
        val handoff = PendingSignOn.take(intent.getStringExtra(EXTRA_REQUEST))
        if (handoff == null) {
            delivered = true
            intent.parcelable<AccountAuthenticatorResponse>(AccountManager.KEY_ACCOUNT_AUTHENTICATOR_RESPONSE)
                ?.onError(AccountManager.ERROR_CODE_CANCELED, "Sign-in request expired")
            finish()
            return
        }
        response = handoff.response
        val request = handoff.request
        // The pairing this request was decided for, as stored now (a re-pair keeps its id).
        val read = runCatching { PairingStore(this).accounts().firstOrNull { it.id == request.paired.id } }
        if (read.isFailure) {
            fail(AccountManager.ERROR_CODE_REMOTE_EXCEPTION, "${BuildConfig.BRAND_NAME} could not read its pairing; try again")
            return
        }
        val paired = read.getOrNull()
        if (paired == null || paired.userId.isNullOrBlank()) {
            fail(AccountManager.ERROR_CODE_BAD_REQUEST, "Pair ${BuildConfig.BRAND_NAME} with ${BuildConfig.IDENTITY_NAME} first.")
            return
        }
        if (!request.stillFor(paired)) {
            fail(AccountManager.ERROR_CODE_BAD_REQUEST, "${BuildConfig.BRAND_NAME} is now paired with another account. Start the sign-in again.")
            return
        }
        if (!paired.canSignOn) {
            fail(AccountManager.ERROR_CODE_BAD_REQUEST, "Sign-in was not enabled for this phone when it was paired. Turn it on at the ${BuildConfig.IDENTITY_NAME} devices page, then unpair ${BuildConfig.BRAND_NAME} and pair it again.")
            return
        }
        render(request.copy(paired = paired))
    }

    private fun render(request: SignOnRequest.Proceed) {
        val density = resources.displayMetrics.density
        val host = runCatching { URI(request.paired.serverUrl).host }.getOrNull() ?: request.paired.serverUrl
        val who = request.paired.username ?: request.paired.userId
        val pad = (24 * density).toInt()
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad * 3, pad, pad)
            setBackgroundColor(ThemeManager.color(context, R.color.ky_background))
            onlyForAccessibilityTools()
        }
        root.addView(TextView(this).apply {
            text = getString(R.string.signon_prompt, request.caller.label, request.origin.removePrefix("https://"), who, host)
            textSize = 18f
            setTextColor(ThemeManager.color(context, R.color.ky_heading))
        })
        root.addView(button(R.string.signon_approve, R.color.ky_cyan, ThemeManager.buttonText(this)) { it.isEnabled = false; approve(request) })
        root.addView(button(R.string.signon_deny, R.color.ky_surface_elevated, ThemeManager.color(this, R.color.ky_muted)) {
            fail(AccountManager.ERROR_CODE_CANCELED, "Sign-in denied")
        })
        setContentView(root)
    }

    private fun button(label: Int, bg: Int, fg: Int, onClick: (Button) -> Unit) = Button(this).apply {
        val density = resources.displayMetrics.density
        text = getString(label)
        setTextColor(fg)
        background = GradientDrawable().apply {
            setColor(ThemeManager.color(context, bg))
            cornerRadius = 14 * density
        }
        setOnClickListener { onClick(this) }
        filterTouchesWhenObscured = true
        layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, (48 * density).toInt())
            .apply { topMargin = (16 * density).toInt() }
    }

    private fun approve(request: SignOnRequest.Proceed) {
        val signature = signatureFor(request) ?: return
        VaultUnlockPrompt.showForSignature(
            activity = this,
            subtitle = getString(R.string.signon_biometric_subtitle, request.caller.label),
            signature = signature,
            description = RequestCardText.details(request.paired.username ?: request.paired.userId, request.paired.serverUrl),
            onAuthenticated = { authed -> signAndRedeem(request, authed) },
            onFailed = { fail(AccountManager.ERROR_CODE_CANCELED, "Authentication was cancelled") },
        )
    }

    /**
     * Whether the pairing on screen is still this phone's; false after failing the request. Asked before
     * each step, up to handing the token over: the phone can be paired again, also for someone else, at any time.
     */
    private fun stillPaired(request: SignOnRequest.Proceed): Boolean {
        val stored = runCatching { PairingStore(this).accounts().firstOrNull { it.id == request.paired.id } }.getOrElse {
            fail(AccountManager.ERROR_CODE_REMOTE_EXCEPTION, "${BuildConfig.BRAND_NAME} could not read its pairing; try again")
            return false
        }
        if (stored?.sameDevice(request.paired) == true) return true
        fail(AccountManager.ERROR_CODE_BAD_REQUEST, "This phone was paired again. Start the sign-in again.")
        return false
    }

    /** The device key of the pairing on screen, ready to sign; null after failing the request. Never makes a key. */
    private fun signatureFor(request: SignOnRequest.Proceed): Signature? {
        if (!stillPaired(request)) return null
        return runCatching { DeviceSigningKey.initSignature(request.paired.keyId) }.getOrElse {
            fail(
                AccountManager.ERROR_CODE_REMOTE_EXCEPTION,
                if (it is DeviceKeyGone) "The device key is gone. Unpair ${BuildConfig.BRAND_NAME}, then pair it again."
                else "${BuildConfig.BRAND_NAME} could not use its device key just now; try again",
            )
            null
        }
    }

    private fun assertion(request: SignOnRequest.Proceed, authed: Signature): String {
        val paired = request.paired
        val input = DeviceAssertion.signingInput(
            deviceId = paired.deviceId,
            userId = paired.userId.orEmpty(),
            serverUrl = paired.serverUrl,
            clientId = request.clientId,
            origin = request.origin,
            cnf = request.cnf,
            nowEpochSeconds = System.currentTimeMillis() / 1000,
            jti = UUID.randomUUID().toString(),
        )
        authed.update(input.toByteArray())
        return DeviceAssertion.compact(input, DeviceAssertion.derToRaw(authed.sign()))
    }

    private fun signAndRedeem(request: SignOnRequest.Proceed, authed: Signature) {
        if (!stillPaired(request)) return
        val assertion = runCatching { assertion(request, authed) }.getOrElse {
            fail(AccountManager.ERROR_CODE_REMOTE_EXCEPTION, "Could not sign the sign-in request")
            return
        }
        Thread {
            val result = TokenClient().redeem(request.paired.serverUrl, request.clientId, assertion)
            runOnUiThread {
                when (result) {
                    is TokenResult.Success -> deliver(result, request)
                    is TokenResult.Failure -> {
                        fail(AccountManager.ERROR_CODE_REMOTE_EXCEPTION, result.userMessage)
                    }
                }
            }
        }.start()
    }

    private fun deliver(result: TokenResult.Success, request: SignOnRequest.Proceed) {
        if (delivered || !stillPaired(request)) return
        // No expiry on purpose: with customTokens the system would cache this token per caller, and its jti is single-use.
        val bundle = Bundle().apply {
            putString(AccountManager.KEY_ACCOUNT_NAME, KyIdentityAccount.name(request.paired))
            putString(AccountManager.KEY_ACCOUNT_TYPE, KyIdentityAccount.TYPE)
            putString(AccountManager.KEY_AUTHTOKEN, result.idToken)
        }
        delivered = true
        response?.onResult(bundle)
        finish()
    }

    private fun fail(code: Int, message: String) {
        if (!delivered) {
            delivered = true
            response?.onError(code, message)
        }
        finish()
    }

    override fun onDestroy() {
        if (!delivered) {
            delivered = true
            response?.onError(AccountManager.ERROR_CODE_CANCELED, "Sign-in cancelled")
        }
        super.onDestroy()
    }
}
