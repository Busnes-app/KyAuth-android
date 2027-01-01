package org.kysecurity.authenticator

import android.app.KeyguardManager
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.DialogInterface
import android.content.Intent
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Rect
import android.graphics.drawable.Drawable
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.LayerDrawable
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.text.InputFilter
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.Space
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import org.kysecurity.authenticator.mfa.IncomingPush
import org.kysecurity.authenticator.mfa.MfaChallenge
import org.kysecurity.authenticator.mfa.MfaMessage
import org.kysecurity.authenticator.mfa.MfaPushChallengeStore
import org.kysecurity.authenticator.mfa.MfaResponseClient
import org.kysecurity.authenticator.mfa.MfaResponseResult
import org.kysecurity.authenticator.mfa.NotificationAccess
import org.kysecurity.authenticator.mfa.RequestCardText
import org.kysecurity.authenticator.pairing.AttestationChallenge
import org.kysecurity.authenticator.pairing.NEEDS_USER_ID
import org.kysecurity.authenticator.pairing.attestationSummary
import org.kysecurity.authenticator.pairing.DeviceKeyGone
import org.kysecurity.authenticator.pairing.DeviceSigningKey
import org.kysecurity.authenticator.pairing.KeyAnswer
import org.kysecurity.authenticator.pairing.ManualPairingRoute
import org.kysecurity.authenticator.pairing.ManualPairingRouter
import org.kysecurity.authenticator.pairing.OtherPerson
import org.kysecurity.authenticator.pairing.PairedAccount
import org.kysecurity.authenticator.pairing.PairingAttempt
import org.kysecurity.authenticator.pairing.PairingCheck
import org.kysecurity.authenticator.pairing.PairingUnclear
import org.kysecurity.authenticator.pairing.PendingPairing
import org.kysecurity.authenticator.pairing.notice
import org.kysecurity.authenticator.pairing.pairingQuestion
import org.kysecurity.authenticator.pairing.replacingOthers
import org.kysecurity.authenticator.pairing.plainUserId
import org.kysecurity.authenticator.pairing.serverName
import org.kysecurity.authenticator.pairing.unpairQuestion
import org.kysecurity.authenticator.pairing.PairingClient
import org.kysecurity.authenticator.pairing.PairingStore
import org.kysecurity.authenticator.pairing.QrPairing
import org.kysecurity.authenticator.pairing.QrPairingParser
import org.kysecurity.authenticator.pairing.ReviewPairingClient
import org.kysecurity.authenticator.signon.KyIdentityAccount
import org.kysecurity.authenticator.signon.PendingAddAccount
import org.kysecurity.authenticator.pairing.ChannelPush
import org.kysecurity.authenticator.pairing.PushCredential
import org.kysecurity.authenticator.pairing.PushRefreshClient
import org.kysecurity.authenticator.pairing.DeviceRevokeClient
import org.kysecurity.authenticator.pairing.PushStore
import org.kysecurity.authenticator.pairing.UnifiedPushRegistrar
import org.kysecurity.authenticator.security.RemovedPasskey
import org.kysecurity.authenticator.security.SecurityWipe
import org.kysecurity.authenticator.security.onlyForAccessibilityTools
import org.kysecurity.authenticator.security.secureWindow
import org.kysecurity.authenticator.security.IdleLock
import org.kysecurity.authenticator.security.AppLockManager
import org.kysecurity.authenticator.security.VaultUnlockPrompt
import org.kysecurity.authenticator.security.PepperGone
import org.kysecurity.authenticator.security.BootTime
import org.kysecurity.authenticator.security.PinFailurePolicy
import org.kysecurity.authenticator.security.PinPolicy
import org.kysecurity.authenticator.totp.TotpVault
import org.kysecurity.authenticator.totp.TotpVaultException
import org.kysecurity.authenticator.totp.TotpEntry
import org.kysecurity.authenticator.totp.TotpDisplay
import org.kysecurity.authenticator.totp.TotpGenerator
import org.kysecurity.authenticator.totp.TotpUriParser
import org.kysecurity.authenticator.totp.UnsupportedTotpException
import org.kysecurity.authenticator.totp.WeakTotpSecretException
import java.io.File
import java.util.UUID
import java.util.concurrent.Executor
import kotlin.math.max
import kotlin.math.min

private const val STATE_ACTIVE_TAB = "active_tab"
private const val STATE_DEMO = "demo"
private const val STATE_DEMO_LOCKED = "demo_locked"
private const val STATE_PAIRING_REQUESTED = "pairing_requested"
/** In `app_lock` prefs: the user chose "Use KyAuth without KyIdentity". A wipe clears it with the rest. */
private const val PREF_LOCAL_USE = "local_use"
private const val ACCOUNT_BUSY = "Pairing or unpairing is already in progress."
private const val STILL_PAIRED = "This phone is still paired. Unlock ${BuildConfig.BRAND_NAME} and unpair it again."
private const val PAIRINGS_CHANGED = "This phone's pairings changed. Try again."
private const val VAULT_UNREADABLE = "The TOTP vault could not be read. ${BuildConfig.BRAND_NAME} stays locked and has not changed it."

class MainActivity : AppCompatActivity() {
    // Resolved per access so MainActivity never holds a stale store across a wipe.
    private val store: PairingStore get() = PairingStore(this)
    private lateinit var qrScanner: QrScanner
    private val executor: Executor by lazy { ContextCompat.getMainExecutor(this) }
    private val handler = Handler(Looper.getMainLooper())
    private val openDialogs = mutableSetOf<AlertDialog>()
    private val idlePreferences get() = getSharedPreferences("app_lock", MODE_PRIVATE)
    private fun idleMinutes() = IdleLock.validatedMinutes(idlePreferences.getInt("idle_lock_minutes", 5))
    private fun idleTimeoutMillis() = idleMinutes() * 60_000L

    private var activeTab = Tab.VAULT
    // Never written to storage; the demo reads and writes no stored state.
    private var demo = false
    private var demoLocked = false
    /** "Pair with KyIdentity" from an unpaired vault: show enrolment until paired or the user goes back. */
    private var pairingRequested = false
    private var nextDemoPushAt = 0L
    private var pendingChallenge: MfaChallenge? = null

    /** The shown request card's countdown and Approve button, which [ticker] updates each second. */
    private class RequestCountdown(val challenge: MfaChallenge, val expiry: TextView, val approve: Button)
    private var requestCountdown: RequestCountdown? = null
    private var challengeObserver: android.content.SharedPreferences.OnSharedPreferenceChangeListener? = null
    private var pendingTotpEntry: TotpEntry? = null
    /** A pairing scan result for the enrollment screen to act on: text, or failure. */
    private var scannedPairing: Result<String>? = null
    private var askedForDistributor = false
    /** This window has shown Android's notification question. Once is enough: a repeated question would come back after every "no". */
    private var askedForNotifications = false
    private var totpEntries = mutableListOf<TotpEntry>()
    private var isVaultLoading = false
    private var vaultLoadGeneration: Long? = null
    /** [totpEntries] came from a successful load; only then may it be saved. */
    private var vaultLoaded = false
    private data class TotpViews(
        val entry: TotpEntry,
        val code: TextView,
        val timer: TextView,
        val progress: ProgressBar,
    )
    private val totpViews = mutableListOf<TotpViews>()
    private val vaultFile: File by lazy { File(filesDir, "totp_vault.bin") }

    private val ticker = object : Runnable {
        override fun run() {
            if (AppLockManager.isUnlocked() && AppLockManager.idleLock.expired(android.os.SystemClock.elapsedRealtime(), idleTimeoutMillis())) {
                lockSensitiveState()
                renderContent()
            }
            if (!isVaultLoading && (AppLockManager.isUnlocked() || (demo && !demoLocked)) && activeTab == Tab.VAULT) {
                updateTotpViews()
            }
            updateRequestCountdown()
            if (!demoLocked) simulateDemoPush()
            handler.postDelayed(this, 1000)
        }
    }

    enum class Tab {
        VAULT, SETTINGS;

        companion object {
            fun restore(name: String?): Tab = entries.firstOrNull { it.name == name } ?: VAULT
        }
    }

    companion object {
        const val EXTRA_ADD_ACCOUNT = "add_account"

        /** One pairing or unpairing at a time in this process: either can delete the device key under the other. */
        private val pairingInProgress = java.util.concurrent.atomic.AtomicBoolean(false)

        /** A registration is under way, so what it stored as pending is not shown yet. */
        @Volatile private var registering = false
        private val TWO_DIGITS = Regex("\\d{2}")

        /** KyAuth's latest copied code, and that code once its period ended and it awaits clearing. Shared, since a window can be recreated meanwhile. */
        private var copiedSensitiveLabel: String? = null
        private var expiredClipLabel: String? = null

        /** The last pairing failure, for the window that shows enrolment: a pairing can outlive the window that started it. */
        private var pairingError: String? = null

        /** A completed review-code exchange awaiting confirmation if the starting window was recreated meanwhile. */
        private var pendingReviewPairing: QrPairing? = null

        /** Asks Firebase for this app's address as it is now; a device test replaces it. */
        @Volatile internal var liveFcmCredential: () -> Result<PushCredential> = ChannelPush::fcmCredential

        /** Every created window, UI thread only. A lock anywhere clears what each one shows. */
        private val windows = mutableSetOf<MainActivity>()
        private val mainHandler = Handler(Looper.getMainLooper())

        private fun clearEveryWindow() {
            if (Looper.myLooper() != Looper.getMainLooper()) {
                mainHandler.post(::clearEveryWindow)
                return
            }
            windows.toList().forEach {
                it.clearSensitiveState()
                it.renderContent()
            }
        }

        /** The window a background result should land in: the newest live one, resumed if any is. */
        private fun currentWindow(): MainActivity? {
            val live = windows.filter { !it.isFinishing && !it.isDestroyed }
            return live.lastOrNull { it.lifecycle.currentState.isAtLeast(androidx.lifecycle.Lifecycle.State.RESUMED) } ?: live.lastOrNull()
        }
    }

    /** Keeps the add-account response across a configuration change: its nonce can be taken only once. */
    class AddAccountHolder : androidx.lifecycle.ViewModel() {
        var response: android.accounts.AccountAuthenticatorResponse? = null

        // Cleared only when the activity finishes for good, never on rotation.
        override fun onCleared() {
            response?.onError(android.accounts.AccountManager.ERROR_CODE_CANCELED, "Pairing cancelled")
            response = null
        }
    }

    private lateinit var addAccountHolder: AddAccountHolder
    private var addAccountResponse: android.accounts.AccountAuthenticatorResponse?
        get() = addAccountHolder.response
        set(value) { addAccountHolder.response = value }

    // Completes the AccountManager addAccount future once pairing has produced the account.
    private fun answerAddAccountIfPossible(paired: PairedAccount? = store.account()): Boolean {
        val response = addAccountResponse ?: return false
        val account = paired?.let { KyIdentityAccount.of(this, it) } ?: return false
        addAccountResponse = null
        response.onResult(Bundle().apply {
            putString(android.accounts.AccountManager.KEY_ACCOUNT_NAME, account.name)
            putString(android.accounts.AccountManager.KEY_ACCOUNT_TYPE, account.type)
        })
        finish()
        return true
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        activeTab = Tab.restore(savedInstanceState?.getString(STATE_ACTIVE_TAB))
        demo = savedInstanceState?.getBoolean(STATE_DEMO) ?: false
        demoLocked = savedInstanceState?.getBoolean(STATE_DEMO_LOCKED) ?: false
        pairingRequested = savedInstanceState?.getBoolean(STATE_PAIRING_REQUESTED) ?: false
        // Transparent bars over the root's background; setRootContentView picks icon contrast.
        enableEdgeToEdge(SystemBarStyle.dark(Color.TRANSPARENT), SystemBarStyle.dark(Color.TRANSPARENT))
        secureWindow(window)
        RemovedPasskey.delete(this)
        // Leftovers of a pairing the process died in. A window opened during a pairing must leave its key alone.
        if (!pairingInProgress.get()) finishRemovals()
        if (PushStore(this).let { (store.accounts().isNotEmpty() && it.transport == PushCredential.FCM) || it.fcmOffered() }) ChannelPush.resume()
        qrScanner = ChannelQrScanner.create(this, ::onQrScanned)
        addAccountHolder = androidx.lifecycle.ViewModelProvider(this)[AddAccountHolder::class.java]
        PendingAddAccount.take(intent.getStringExtra(EXTRA_ADD_ACCOUNT))?.let { addAccountResponse = it }
        windows.add(this)
        AppLockManager.onLock = { clearEveryWindow() }
        onBackPressedDispatcher.addCallback(this, backFromPairing)
        IncomingPush.ensureChannel(this)
        handler.post(ticker)
        // A request answered by the activity this one replaced, or a new push, shows up without a resume.
        challengeObserver = MfaPushChallengeStore(this).observe {
            val loaded = storedChallenge()
            if (loaded != null && loaded.challengeId != pendingChallenge?.challengeId) activeTab = Tab.VAULT // Settings never shows the card
            pendingChallenge = loaded
            if (!isDestroyed) renderContent()
        }
    }

    override fun onResume() {
        super.onResume()
        if (answerAddAccountIfPossible()) return
        if (demo) {
            renderContent()
            return
        }
        runCatching { KyIdentityAccount.refreshVisibility(this) }
        loadPendingPushChallenge()
        val asking = askForNotifications()
        if (!AppLockManager.isUnlocked()) {
            // Android's question would close the prompt; the resume after its answer shows it.
            if (!asking) unlockForVault()
        } else {
            runCatching { loadTotpEntries() }.onFailure {
                lockSensitiveState()
                toast(VAULT_UNREADABLE)
            }
        }
        renderContent()
        checkPushToken()
        prepareUnifiedPushForPairing()
    }

    /** A push request is answered from the lock screen with one signing prompt; a vault unlock prompt first would only add a second one. */
    private fun unlockForVault() {
        if (pendingChallenge == null && showsVault()) unlockWithPrompt(silent = true)
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        // Usually onResume follows and goes on. After two refusals Android can answer without having shown anything.
        if (requestCode != NotificationAccess.REQUEST || !lifecycle.currentState.isAtLeast(androidx.lifecycle.Lifecycle.State.RESUMED)) return
        if (answerAddAccountIfPossible()) return
        if (!demo && !AppLockManager.isUnlocked()) unlockForVault()
    }

    /**
     * Compares the address Firebase has for this app with the ones the servers hold. If the message that
     * it changed never arrived, requests would go nowhere and nothing would say so.
     */
    private fun checkPushToken() {
        if (pairingIds().isEmpty() || PushStore(this).transport != PushCredential.FCM) return
        Thread {
            val live = liveFcmCredential().getOrNull() ?: return@Thread
            runOnUiThread {
                val push = PushStore(this)
                val ids = pairingIds()
                if (isFinishing || isDestroyed || push.transport != PushCredential.FCM) return@runOnUiThread
                val known = ids.filter(push::refreshPending)
                push.fcmTokenChanged(live, ids)
                if (ids.filter(push::refreshPending) != known && AppLockManager.isUnlocked()) renderContent()
            }
        }.start()
    }

    /**
     * An unpaired UnifiedPush device asks for a distributor now, not at the Pair tap: the endpoint
     * arrives asynchronously, and a KyIdentity pairing QR expires in 90 seconds.
     */
    private fun prepareUnifiedPushForPairing() {
        val push = PushStore(this)
        if (askedForDistributor || showsVault()) return
        val id = store.newId()
        if (push.transport != PushCredential.UNIFIED_PUSH || push.unifiedPushCredential(id) != null) return
        askedForDistributor = true
        registerUnifiedPush(listOf(id)) { it?.let(::toast) }
    }

    override fun onStop() {
        super.onStop()
        if (!isChangingConfigurations) {
            lockSensitiveState()
            renderContent()
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        windows.remove(this)
        challengeObserver?.let { MfaPushChallengeStore(this).stopObserving(it) }
        handler.removeCallbacks(ticker)
        vaultLoadGeneration = null
        dismissSensitiveDialogs()
        totpEntries.clear()
        totpViews.clear()
    }

    private fun recordVaultActivity(): Boolean {
        if (!AppLockManager.isUnlocked()) return true
        if (AppLockManager.idleLock.activity(android.os.SystemClock.elapsedRealtime(), idleTimeoutMillis())) return true
        lockSensitiveState()
        renderContent()
        return false
    }

    override fun dispatchTouchEvent(event: android.view.MotionEvent): Boolean {
        if (event.action == android.view.MotionEvent.ACTION_DOWN && !recordVaultActivity()) return true
        return super.dispatchTouchEvent(event)
    }

    override fun dispatchKeyEvent(event: android.view.KeyEvent): Boolean {
        if (event.action == android.view.KeyEvent.ACTION_DOWN && !recordVaultActivity()) return true
        return super.dispatchKeyEvent(event)
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putString(STATE_ACTIVE_TAB, activeTab.name)
        outState.putBoolean(STATE_DEMO, demo)
        outState.putBoolean(STATE_DEMO_LOCKED, demoLocked)
        outState.putBoolean(STATE_PAIRING_REQUESTED, pairingRequested)
        super.onSaveInstanceState(outState)
    }

    private fun renderContent() {
        requestCountdown = null
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(ThemeManager.color(context, R.color.ky_background))
        }
        applyRootPadding(root)

        val account = store.account()
        demo = DemoMode.active(demo, account)
        if (!demo) demoLocked = false
        val enrolling = !demo && !showsVault()
        when {
            demo && demoLocked -> renderLockScreen(root, DemoMode.account)
            demo -> {
                if (totpEntries.isEmpty()) totpEntries = DemoMode.entries().toMutableList()
                renderDashboard(root, DemoMode.account)
            }
            enrolling -> renderEnrollmentView(root)
            !AppLockManager.isUnlocked() -> renderLockScreen(root, account)
            else -> renderDashboard(root, account)
        }

        backFromPairing.isEnabled = !demo && pairingRequested
        setRootContentView(if (enrolling) withLegalFooter(root) else root)
    }

    /** Back from "Pair with KyIdentity" or "Add server" returns to the vault; enabled only while that enrolment shows. */
    private val backFromPairing = object : androidx.activity.OnBackPressedCallback(false) {
        override fun handleOnBackPressed() {
            pairingRequested = false
            renderContent()
        }
    }

    /** Paired, perhaps unconfirmed, and not adding a server, or an unpaired phone that keeps a vault or chose to use KyAuth without KyIdentity. */
    private fun showsVault() = !pairingRequested && (store.account() != null || pendingPairings().isNotEmpty() ||
        (addAccountResponse == null && (idlePreferences.getBoolean(PREF_LOCAL_USE, false) || vaultFile.exists())))

    private fun useWithoutKyIdentity() {
        idlePreferences.edit().putBoolean(PREF_LOCAL_USE, true).apply()
        pairingRequested = false
        renderContent()
        if (!AppLockManager.isUnlocked()) unlockWithPrompt()
    }

    private fun requestPairing() {
        pairingRequested = true
        askedForDistributor = false // an explicit request: the new server's endpoint is registered now
        pairingError = null
        renderContent()
        prepareUnifiedPushForPairing()
    }

    private fun showPairingError(message: String) {
        pairingError = message
        if (!isDestroyed) renderContent()
    }

    // ==========================================
    // 1. Enrollment / Pairing Screen
    // ==========================================

    private fun renderEnrollmentView(root: LinearLayout) {
        root.gravity = Gravity.CENTER_HORIZONTAL

        val scroll = ScrollView(this).apply {
            isFillViewport = true
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f,
            )
        }
        val column = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
        }

        column.addView(brand(BuildConfig.BRAND_NAME))
        renderClockNotice(column) // while adding a server
        column.addView(title("Connect your account"))
        column.addView(message("Scan the 90-second QR code from ${BuildConfig.IDENTITY_NAME}. The pairing credential is used once and never stored."))

        // Rendered from shared state: a pairing started in a window rotated away still shows here.
        val pairing = pairingInProgress.get()
        val error = statusMessage(Status.DANGER).apply { text = pairingError.orEmpty() }
        val progress = ProgressBar(this).apply { visibility = if (pairing) ProgressBar.VISIBLE else ProgressBar.GONE }

        val btnScan = primaryButton(getString(R.string.scan_qr)).apply {
            isEnabled = !pairing
            setOnClickListener {
                pairingError = null
                error.text = ""
                confirmQrScan(ScanPurpose.PAIRING)
            }
        }
        scannedPairing?.let { scanned ->
            scannedPairing = null
            scanned.onFailure { error.text = getString(R.string.scan_failed) }
                .mapCatching { QrPairingParser.parse(it) }
                .onSuccess { showPairingConfirmation(it) }
                .onFailure { if (scanned.isSuccess) error.text = it.message ?: "Invalid ${BuildConfig.IDENTITY_NAME} QR code" }
        }
        pendingReviewPairing?.let { reviewPairing ->
            pendingReviewPairing = null
            showPairingConfirmation(reviewPairing)
        }

        val btnManual = secondaryButton("Enter code manually").apply {
            isEnabled = !pairing
            setOnClickListener { showManualPairingDialog() }
        }

        val btnLocal = secondaryButton(branded(R.string.use_without_kyidentity)).apply {
            setOnClickListener { useWithoutKyIdentity() }
        }

        val btnDemo = ghostButton(getString(R.string.demo_try)).apply {
            setOnClickListener { startDemo() }
        }

        column.addView(btnScan, centeredWidthParams(maxWidthDp = 480))
        column.addView(btnManual, centeredWidthParams(top = 10, maxWidthDp = 480))
        if (store.account() == null) {
            if (addAccountResponse == null) column.addView(btnLocal, centeredWidthParams(top = 10, maxWidthDp = 480)) // an app asked for a pairing
            column.addView(btnDemo, centeredWidthParams(top = 10, maxWidthDp = 480))
        }
        column.addView(progress)
        column.addView(error, centeredWidthParams(maxWidthDp = 480))

        scroll.addView(
            column,
            FrameLayout.LayoutParams(
                if (isCompactWidth()) FrameLayout.LayoutParams.MATCH_PARENT else dp(cappedContentWidthDp(560)),
                FrameLayout.LayoutParams.WRAP_CONTENT,
            ).apply { gravity = Gravity.CENTER_HORIZONTAL },
        )
        root.addView(scroll)
    }

    private fun showPairingConfirmation(pairing: QrPairing) {
        // Checked before anything is created: the proof request needs it.
        if (!pairing.pairingToken.isNullOrBlank() && pairing.userId.isNullOrBlank()) return showPairingError(NEEDS_USER_ID)
        val server = runCatching { serverName(pairing.serverUrl) }.getOrElse { return showPairingError(it.message ?: "Pairing failed") }
        val existing = store.accounts().firstOrNull { MfaMessage.origin(it.serverUrl) == MfaMessage.origin(pairing.serverUrl) }
        val others = pairing.userId?.let { store.others(pairing.serverUrl, it) }.orEmpty()
        val dialog = AlertDialog.Builder(this)
            .setTitle(branded(R.string.pairing_title))
            .setMessage(pairingQuestion(pairing, existing, others))
            .setNegativeButton("Cancel", null)
            .setPositiveButton(if (others.isEmpty()) "Pair" else "Replace") { _, _ ->
                // Resolved first, so a missing endpoint never spends the pairing token.
                val id = store.idFor(pairing.serverUrl)
                SecurityWipe.stagePairing(this, id, pairing.serverUrl)
                val pushStore = PushStore(this)
                val transport = pushStore.transport
                val unifiedPush = pushStore.unifiedPushCredential(id)
                if (transport == PushCredential.UNIFIED_PUSH && unifiedPush == null) {
                    registerUnifiedPush(listOf(id)) { (currentWindow() ?: this).showPairingError(it ?: getString(R.string.push_waiting_for_distributor)) }
                    return@setPositiveButton
                }
                authenticateWithBiometrics(
                    reason = "Pair with $server",
                    onSuccess = {
                        if (!pairingInProgress.compareAndSet(false, true)) {
                            showPairingError(ACCOUNT_BUSY)
                            return@authenticateWithBiometrics
                        }
                        pairingError = null
                        registering = true
                        renderContent()
                        Thread {
                            val rePair = runCatching { store.accounts().any { it.id == id } }.getOrDefault(false)
                            val result = runCatching {
                                val credential = if (transport == PushCredential.UNIFIED_PUSH) checkNotNull(unifiedPush) else ChannelPush.fcmCredential()
                                    .getOrElse { throw IllegalStateException(branded(R.string.fcm_unavailable, it.message ?: it.javaClass.simpleName), it) }
                                // Before the attempt's own checked writes, which then keep it too: a lost one would list this phone twice.
                                val deviceIdentifier = store.deviceIdentifier(pairing.serverUrl)
                                PairingAttempt(store, pushStore).run(id, pairing, android.os.Build.MODEL, credential, AttestationChallenge.forPairing(pairing), others) { key, push ->
                                    PairingClient().register(
                                        pairing = pairing,
                                        deviceName = android.os.Build.MODEL,
                                        deviceIdentifier = deviceIdentifier,
                                        push = push,
                                        publicKeyBase64 = key.publicKeyBase64,
                                        attestationChain = key.attestationChain,
                                    )
                                }
                            }
                            // Lands in this window, or the one now on screen if this one was recreated meanwhile.
                            runOnUiThread { with(presentWindow()) {
                                registering = false
                                pairingInProgress.set(false)
                                result.onSuccess(::onPaired).onFailure {
                                    val reason = it.message ?: "Pairing failed"
                                    when {
                                        it is PairingUnclear -> onPairingUnclear(reason)
                                        rePair -> showPairingEnd(branded(R.string.pairing_failed_old_kept, reason.trimEnd('.')))
                                        else -> showPairingError(reason)
                                    }
                                }
                            } }
                        }.start()
                    },
                    onError = { showPairingError(it) },
                )
            }
            .showKyDialog()
        if (others.isNotEmpty()) dialog.getButton(DialogInterface.BUTTON_NEGATIVE)?.requestFocus()
    }

    private fun onPaired(account: PairedAccount) {
        val shown = !isFinishing && !isDestroyed // false only when every window has gone
        // The new device and key cannot answer a request made to this server's old pairing.
        MfaPushChallengeStore(this).clear(account.id)
        if (pendingChallenge?.pairingId == account.id) pendingChallenge = null
        runCatching { KyIdentityAccount.sync(this, store.accounts()) }
        pairingRequested = false
        // Now, not at the next start: the first request can come any moment. The rest follows the answer, in onResume.
        if (shown && askForNotifications()) return renderContent()
        if (answerAddAccountIfPossible(account) || !shown) return
        renderContent()
        if (!AppLockManager.isUnlocked()) unlockWithPrompt()
    }

    /** The server may have paired this phone, so its request can come any moment too. */
    private fun onPairingUnclear(reason: String) {
        pairingRequested = false // what is pending shows in the vault
        showPairingEnd(branded(R.string.pairing_unclear, reason.trimEnd('.'))) { askForNotifications() }
    }

    /** Says how a pairing that kept something ended; [then] once that is read. A pending one also stays on screen as [pendingCard]. */
    private fun showPairingEnd(message: String, then: () -> Unit = {}) {
        showPairingError(message)
        if (isFinishing || isDestroyed) return
        AlertDialog.Builder(this).setTitle(branded(R.string.pairing_title)).setMessage(message)
            .setPositiveButton("OK") { _, _ -> then() }.setOnCancelListener { then() }.showKyDialog()
    }

    private fun showManualPairingDialog() {
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 24, 48, 24)
        }
        val serverInput = EditText(this).apply { hint = "Server URL (e.g. https://auth.example.com)"; styleInput(this) }
        val tokenInput = EditText(this).apply { hint = "Pairing Token or PIN"; styleInput(this); onlyForAccessibilityTools(); noKeyboardLearning() }
        val userInput = EditText(this).apply { hint = "User ID"; styleInput(this) }

        // Krotri builds have their identity server built in and never ask for an address.
        if (BuildConfig.IDENTITY_SERVER.isEmpty()) container.addView(serverInput)
        container.addView(tokenInput)
        container.addView(userInput)

        AlertDialog.Builder(this)
            .setTitle("Manual ${BuildConfig.IDENTITY_NAME} Pairing")
            .setView(container)
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Pair") { _, _ ->
                val missingMessage = getString(
                    if (BuildConfig.IDENTITY_SERVER.isEmpty()) R.string.manual_pairing_required else R.string.manual_pairing_token_required,
                )
                when (
                    val route = ManualPairingRouter.route(
                        rawServerUrl = serverInput.text.toString(),
                        rawCode = tokenInput.text.toString(),
                        rawUserId = userInput.text.toString(),
                        missingRequiredMessage = missingMessage,
                    )
                ) {
                    is ManualPairingRoute.Rejected -> showPairingError(route.message)
                    is ManualPairingRoute.Normal -> showPairingConfirmation(route.pairing)
                    is ManualPairingRoute.Review -> exchangeReviewCode(route)
                }
            }
            .showKyDialog()
    }

    private fun exchangeReviewCode(route: ManualPairingRoute.Review) {
        if (!pairingInProgress.compareAndSet(false, true)) {
            showPairingError(ACCOUNT_BUSY)
            return
        }
        pairingError = null
        pendingReviewPairing = null
        renderContent()
        Thread {
            val result = runCatching { ReviewPairingClient().exchange(route) }
            mainHandler.post {
                pairingInProgress.set(false)
                val target = this@MainActivity.takeUnless { it.isFinishing || it.isDestroyed } ?: currentWindow()
                result.onSuccess { pairing ->
                    pendingReviewPairing = pairing
                    if (target != null && target.lifecycle.currentState.isAtLeast(androidx.lifecycle.Lifecycle.State.RESUMED)) {
                        target.renderContent()
                    }
                }.onFailure {
                    pairingError = it.message ?: "Pairing failed"
                    target?.takeUnless { it.isFinishing || it.isDestroyed }?.renderContent()
                }
            }
        }.start()
    }

    // ==========================================
    // 2. Lock Screen / Authentication Gate
    // ==========================================

    private fun renderLockScreen(screen: LinearLayout, account: PairedAccount?) {
        val root = dashboardContainer().apply { gravity = Gravity.CENTER }
        screen.addView(dashboardScroll().apply { addView(root) })

        root.addView(kyAuthWordmark(textSize = 34f, iconSizeDp = 64, centered = true))
        // The request is signed by the device key, never the vault key, so it needs no unlock.
        // The ways to unlock stay below it: this phone doesn't hear when a request has ended elsewhere.
        renderClockNotice(root)
        val requested = renderPendingChallenge(root, account)
        if (!requested) renderLockTitle(root, account)
        renderUnlockControls(root, requested)
        if (requested) return
        root.addView(secondaryButton("About ${BuildConfig.BRAND_NAME}").apply {
            setOnClickListener { showAboutDialog(this@MainActivity) }
        }, lockActionParams(top = 8))
        if (demo) {
            root.addView(ghostButton(getString(R.string.demo_exit)).apply {
                setOnClickListener { exitDemo() }
            }, lockActionParams(top = 8))
        } else {
            root.addView(ghostButton(branded(R.string.reset_kyauth)).apply {
                setTextColor(ThemeManager.color(context, R.color.ky_danger))
                setOnClickListener { confirmReset() }
            }, lockActionParams(top = 8))
        }
    }

    private fun lockActionParams(top: Int = 0) = centeredWidthParams(top = top, maxWidthDp = 480).apply {
        if (isCompactWidth()) {
            marginStart = dp(12)
            marginEnd = dp(12)
        }
    }

    private fun renderLockTitle(root: LinearLayout, account: PairedAccount?) {
        root.addView(TextView(this).apply {
            text = getString(R.string.vault_locked)
            textSize = 12f
            typeface = context.spaceGrotesk()
            gravity = Gravity.CENTER
            letterSpacing = 0.18f
            setTextColor(ThemeManager.color(context, R.color.ky_cyan))
            setPadding(0, dp(4), 0, dp(24))
        })
        root.addView(TextView(this).apply {
            text = getString(R.string.unlock_your_vault)
            textSize = 24f
            typeface = context.spaceGrotesk(bold = true)
            gravity = Gravity.CENTER
            setTextColor(ThemeManager.color(context, R.color.ky_heading))
        })
        root.addView(TextView(this).apply {
            text = if (account != null) getString(R.string.paired_to, account.serverUrl) else getString(R.string.unlock_unpaired)
            textSize = 15f
            gravity = Gravity.CENTER
            setTextColor(ThemeManager.color(context, R.color.ky_muted))
            setPadding(dp(16), dp(10), dp(16), dp(24))
        })
    }

    /** Fingerprint or screen lock, the PIN if there is one, and what went wrong with them. [requested]: a sign-in request stands above and comes first. */
    private fun renderUnlockControls(root: LinearLayout, requested: Boolean) {
        val error = statusMessage(Status.DANGER)
        if (!demo) {
            val failureState = AppLockManager.getFailureState(this)
            val retryWaitSec = PinFailurePolicy.secondsUntilRetry(failureState, BootTime.now(this))

            if (retryWaitSec > 0) {
                error.text = getString(R.string.pin_retry_wait, retryWaitSec)
            } else if (failureState.failedAttempts > 0) {
                val remaining = PinFailurePolicy.attemptsRemaining(failureState)
                error.text = getString(R.string.pin_attempts_remaining, remaining)
            }
        }

        val label = getString(R.string.unlock_biometrics)
        val btnBiometric = (if (requested) secondaryButton(label) else primaryButton(label)).apply {
            minHeight = dp(56)
            setOnClickListener {
                if (demo) {
                    demoLocked = false
                    renderContent()
                } else {
                    unlockWithPrompt(onError = { error.text = it })
                }
            }
        }
        root.addView(btnBiometric, lockActionParams())

        if (!demo && AppLockManager.isPinEnabled(this) && AppLockManager.hasPinSet(this)) {
            val pinInput = EditText(this).apply {
                hint = "Enter PIN"
                inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
                gravity = Gravity.CENTER
                styleInput(this)
                onlyForAccessibilityTools()
            }
            val btnPin = secondaryButton("Unlock with PIN").apply {
                setOnClickListener {
                    val pin = pinInput.text.toString()
                    unlockVault(
                        unlock = { AppLockManager.unlockWithPin(this@MainActivity, pin) },
                        onError = {
                            renderContent()
                            toast(if (it is PepperGone) branded(R.string.pin_key_gone) else "Unable to unlock vault.")
                        },
                    )
                }
            }
            root.addView(pinInput, lockActionParams(top = 14))
            root.addView(btnPin, lockActionParams(top = 10))
        }

        root.addView(error.apply { gravity = Gravity.CENTER }, centeredWidthParams(top = 8, maxWidthDp = 480))
    }

    /** The way out of a vault that can no longer open. Five wrong PINs already allow the same wipe. */
    private fun confirmReset() {
        AlertDialog.Builder(this)
            .setTitle(branded(R.string.reset_kyauth))
            .setMessage(branded(R.string.reset_kyauth_message))
            .setNegativeButton("Cancel", null)
            .setPositiveButton(getString(R.string.reset_kyauth_confirm)) { _, _ ->
                SecurityWipe.wipe(this)
                pendingChallenge = null
                lockSensitiveState()
                renderContent()
            }
            .showKyDialog()
    }

    // ==========================================
    // 3. Main Dashboard & Tabs
    // ==========================================

    private fun renderDashboard(root: LinearLayout, account: PairedAccount?) {
        val header = kyAuthWordmark(textSize = 32f, iconSizeDp = 56).apply {
            setPadding(0, dp(12), 0, dp(28))
        }
        root.addView(header, centeredWidthParams(maxWidthDp = dashboardMaxWidthDp()))

        val scroll = dashboardScroll()
        val container = dashboardContainer()
        scroll.addView(container, scrollContentParams())
        renderActiveTab(container, account)
        root.addView(scroll)
        root.addView(bottomNavigation().also {
            // The keyboard's space comes out of the page, so the page gets the bar's while it is open.
            ViewCompat.setOnApplyWindowInsetsListener(it) { bar, insets ->
                bar.visibility = if (insets.getInsets(WindowInsetsCompat.Type.ime()).bottom > 0) View.GONE else View.VISIBLE
                insets
            }
        }, navigationParams())
    }

    private fun dashboardScroll() = ScrollView(this).apply {
        isFillViewport = true
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            0,
            1f,
        ).apply { bottomMargin = dp(16) }
    }

    private fun dashboardContainer() = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
    }

    private fun renderActiveTab(container: LinearLayout, account: PairedAccount?) {
        when (activeTab) {
            Tab.VAULT -> renderTotpTab(container, account)
            Tab.SETTINGS -> renderSettingsTab(container, account)
        }
    }

    // ==========================================
    // Vault
    // ==========================================

    private fun renderTotpTab(container: LinearLayout, account: PairedAccount?) {
        totpViews.clear()
        val headerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = fullWidthParams(bottom = 16)
        }
        val headerTitle = TextView(this).apply {
            text = getString(R.string.tab_totp)
            textSize = 20f
            typeface = context.spaceGrotesk(bold = true)
            setTextColor(ThemeManager.color(context, R.color.ky_heading))
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        val addButton = Button(this).apply {
            contentDescription = "Add TOTP account"
            minWidth = 0
            minHeight = 0
            stateListAnimator = null
            elevation = 0f
            setCompoundDrawablesWithIntrinsicBounds(0, R.drawable.ic_add, 0, 0)
            compoundDrawables[1]?.setTint(ThemeManager.color(context, R.color.ky_cyan))
            background = GradientDrawable().apply {
                setColor(ThemeManager.color(context, R.color.ky_surface_elevated))
                cornerRadius = dp(22).toFloat()
                setStroke(dp(1), ThemeManager.color(context, R.color.ky_border))
            }
            layoutParams = LinearLayout.LayoutParams(dp(44), dp(44))
            setOnClickListener { showAddTotpOptionsDialog() }
        }
        headerRow.addView(headerTitle)
        headerRow.addView(addButton)
        if (!demo) {
            pendingPairings().forEach { container.addView(pendingCard(it), fullWidthParams(bottom = 16)) }
            store.accounts().let { all -> all.forEach { renderPushBanner(container, it, named = all.size > 1) } }
            renderPinRenewal(container)
        }
        container.addView(headerRow)
        renderClockNotice(container)
        renderPendingChallenge(container, account)

        if (totpEntries.isEmpty()) {
            container.addView(emptyState("No codes yet", "Tap + to scan a QR code or add an account by hand."))
            return
        }

        val nowSec = System.currentTimeMillis() / 1000
        val cards = mutableListOf<View>()
        for (entry in totpEntries) {
            val card = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                background = cardBackground()
                setPadding(dp(20), dp(18), dp(20), dp(18))
                layoutParams = fullWidthParams(bottom = 12)
            }

            val display = TotpDisplay.state(entry, nowSec, getString(R.string.totp_code_unavailable))

            val titleView = TextView(this).apply {
                text = entry.title
                textSize = 17f
                typeface = context.spaceGrotesk(bold = true)
                setTextColor(ThemeManager.color(context, R.color.ky_heading))
            }
            card.addView(titleView)

            entry.url?.let { url ->
                val urlView = TextView(this).apply {
                    text = url
                    textSize = 13f
                    setTextColor(ThemeManager.color(context, R.color.ky_muted))
                    setPadding(0, dp(4), 0, 0)
                }
                card.addView(urlView)
            }

            val codeView = TextView(this).apply {
                text = display.formattedCode
                textSize = 34f
                typeface = context.spaceGrotesk(bold = true)
                fontFeatureSettings = "tnum" // every digit one width, so the code never shifts as it changes
                setTextColor(ThemeManager.color(context, R.color.ky_heading))
                setPadding(0, 8, 0, 8)
                setOnClickListener {
                    if (!vaultOpen()) return@setOnClickListener
                    val current = TotpDisplay.state(entry, System.currentTimeMillis() / 1000, getString(R.string.totp_code_unavailable))
                    val code = current.code ?: return@setOnClickListener
                    val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    copyTotpCode(clipboard, code, current.remainingSeconds)
                    Toast.makeText(this@MainActivity, getString(R.string.copy_code), Toast.LENGTH_SHORT).show()
                }
                isClickable = display.code != null
                onlyForAccessibilityTools()
            }
            val timerView = if (display.requiresReenrolment) {
                statusMessage(Status.WARNING, getString(R.string.totp_secret_too_short), size = 14f)
            } else {
                TextView(this).apply {
                    text = getString(R.string.totp_expiry, display.remainingSeconds)
                    textSize = 14f
                    setTextColor(ThemeManager.color(context, R.color.ky_muted))
                }
            }

            card.addView(codeView)
            card.addView(timerView)
            if (display.shortKey) card.addView(statusMessage(Status.WARNING, getString(R.string.totp_short_key), size = 13f))
            val progressView = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
                visibility = if (display.code == null) View.GONE else View.VISIBLE
                progressTintList = ColorStateList.valueOf(ThemeManager.color(context, R.color.ky_cyan))
                progressBackgroundTintList = ColorStateList.valueOf(ThemeManager.color(context, R.color.ky_border))
                max = entry.periodSeconds.toInt()
                progress = max(0, display.remainingSeconds.toInt())
            }
            card.addView(progressView, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(4)).apply { topMargin = dp(14) })
            totpViews.add(TotpViews(entry, codeView, timerView, progressView))

            entry.notes?.let { notes ->
                val notesView = TextView(this).apply {
                    text = notes
                    textSize = 13f
                    setTextColor(ThemeManager.color(context, R.color.ky_muted))
                    setPadding(0, dp(10), 0, 0)
                }
                card.addView(notesView)
            }

            card.setOnLongClickListener {
                showEditOrDeleteTotpDialog(entry)
                true
            }
            cards.add(card)
        }
        addAdaptiveCards(container, cards)
    }

    private fun updateTotpViews() {
        val now = System.currentTimeMillis() / 1000
        val unavailable = getString(R.string.totp_code_unavailable)
        totpViews.forEach { views ->
            val display = TotpDisplay.state(views.entry, now, unavailable)
            views.code.text = display.formattedCode
            views.code.isClickable = display.code != null
            views.timer.text = if (display.requiresReenrolment) getString(R.string.totp_secret_too_short)
                else getString(R.string.totp_expiry, display.remainingSeconds)
            views.progress.visibility = if (display.code == null) View.GONE else View.VISIBLE
            views.progress.progress = max(0, display.remainingSeconds.toInt())
        }
    }

    private fun showAddTotpOptionsDialog() {
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(24), dp(24), dp(20))
        }
        val titleView = TextView(this).apply {
            text = getString(R.string.add_to_totp_vault)
            textSize = 20f
            typeface = context.spaceGrotesk(bold = true)
            setTextColor(ThemeManager.color(context, R.color.ky_heading))
            setPadding(0, 0, 0, dp(4))
        }
        val messageView = TextView(this).apply {
            text = getString(R.string.add_totp_choice)
            textSize = 14f
            setTextColor(ThemeManager.color(context, R.color.ky_muted))
            setPadding(0, 0, 0, dp(18))
        }
        container.addView(titleView)
        container.addView(messageView)

        var dialog: AlertDialog? = null

        val btnScan = primaryButton(getString(R.string.scan_qr)).apply {
            setOnClickListener {
                dialog?.dismiss()
                confirmQrScan(ScanPurpose.TOTP)
            }
        }
        val btnManual = secondaryButton(getString(R.string.add_manually)).apply {
            setOnClickListener {
                dialog?.dismiss()
                showAddTotpDialog()
            }
        }
        val btnCancel = ghostButton("Cancel").apply {
            setOnClickListener { dialog?.dismiss() }
        }

        container.addView(btnScan, fullWidthParams(bottom = 10))
        container.addView(btnManual, fullWidthParams(bottom = 6))
        container.addView(btnCancel, fullWidthParams())

        dialog = AlertDialog.Builder(this)
            .setView(container)
            .showKyDialog()
    }

    private fun confirmQrScan(purpose: ScanPurpose) {
        AlertDialog.Builder(this)
            .setTitle(R.string.qr_camera_title)
            .setMessage(R.string.qr_camera_notice)
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.qr_camera_continue) { _, _ -> qrScanner.scan(purpose) }
            .showKyDialog()
    }

    /**
     * A scan result can arrive in an activity recreated while the scanner was open, before
     * onResume has loaded the vault or rendered a screen. Until then it is only stashed: adding a
     * TOTP entry to the not-yet-loaded list and saving would overwrite the vault.
     */
    private fun onQrScanned(purpose: ScanPurpose, text: String?) {
        val resumed = lifecycle.currentState.isAtLeast(androidx.lifecycle.Lifecycle.State.RESUMED)
        when (purpose) {
            ScanPurpose.PAIRING -> {
                scannedPairing = text?.let { Result.success(it) } ?: Result.failure(IllegalStateException())
                if (resumed) renderContent() // else onResume renders and the enrollment screen consumes it
            }
            ScanPurpose.TOTP -> {
                if (text == null) return
                val entry = runCatching { TotpUriParser.parse(text) }.getOrElse {
                    val message = when (it) {
                        is WeakTotpSecretException -> getString(R.string.totp_secret_too_short)
                        is UnsupportedTotpException -> branded(R.string.totp_unsupported)
                        else -> "Invalid OTP QR code"
                    }
                    Toast.makeText(this, message, Toast.LENGTH_LONG).show()
                    return
                }
                if (resumed) queueTotpEntry(entry) else pendingTotpEntry = entry // loadTotpEntries adds it
            }
        }
    }

    private fun showAddTotpDialog() {
        val form = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(24), dp(24), dp(20))
        }
        val titleView = TextView(this).apply {
            text = getString(R.string.add_manually)
            textSize = 20f
            typeface = context.spaceGrotesk(bold = true)
            setTextColor(ThemeManager.color(context, R.color.ky_heading))
            setPadding(0, 0, 0, dp(4))
        }
        val subtitleView = TextView(this).apply {
            text = getString(R.string.add_totp_description)
            textSize = 14f
            setTextColor(ThemeManager.color(context, R.color.ky_muted))
            setPadding(0, 0, 0, dp(16))
        }
        form.addView(titleView)
        form.addView(subtitleView)

        val titleInput = EditText(this).apply { hint = "Account Name (e.g. GitHub)"; styleInput(this) }
        val secretInput = EditText(this).apply { hint = "Secret Key (Base32)"; styleInput(this); noKeyboardLearning(); onlyForAccessibilityTools() }
        val urlInput = EditText(this).apply { hint = "Website (URL) (optional)"; styleInput(this) }
        val notesInput = EditText(this).apply {
            hint = "Notes (optional)"
            minLines = 3
            gravity = Gravity.TOP
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_CAP_SENTENCES or InputType.TYPE_TEXT_FLAG_MULTI_LINE
            styleInput(this)
        }
        form.addView(titleInput, fullWidthParams(bottom = 10))
        form.addView(secretInput, fullWidthParams(bottom = 10))
        form.addView(urlInput, fullWidthParams(bottom = 10))
        form.addView(notesInput, fullWidthParams(bottom = 18))

        var dialog: AlertDialog? = null

        val actions = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.END
        }
        val btnCancel = ghostButton("Cancel").apply {
            setOnClickListener { dialog?.dismiss() }
        }
        val btnSave = primaryButton("Save").apply {
            setPadding(dp(24), 0, dp(24), 0)
            setOnClickListener {
                val title = titleInput.text.toString().trim()
                val secret = secretInput.text.toString().trim().replace(" ", "")
                val url = urlInput.text.toString().trim().ifBlank { null }
                val notes = notesInput.text.toString().trim().ifBlank { null }
                if (title.isNotBlank() && secret.isNotBlank()) {
                    runCatching {
                        TotpGenerator.requireStrongSecret(secret)
                        TotpEntry(
                            title = title,
                            secretBase32 = secret,
                            url = url,
                            notes = notes,
                        )
                    }.onSuccess {
                        if (addTotpEntry(it)) dialog?.dismiss()
                    }.onFailure {
                        if (it is WeakTotpSecretException) {
                            secretInput.error = getString(R.string.totp_secret_too_short)
                            secretInput.requestFocus()
                        } else Toast.makeText(this@MainActivity, it.message ?: "Invalid secret", Toast.LENGTH_SHORT).show()
                    }
                } else {
                    Toast.makeText(this@MainActivity, "Account name and secret key are required", Toast.LENGTH_SHORT).show()
                }
            }
        }
        actions.addView(btnCancel)
        actions.addView(btnSave, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { marginStart = dp(8) })
        form.addView(actions)

        val scrollView = ScrollView(this).apply {
            clipToPadding = false
            addView(form)
        }

        dialog = AlertDialog.Builder(this)
            .setView(scrollView)
            .showKyDialog()
    }

    private fun showEditTotpDialog(entry: TotpEntry) {
        if (!vaultOpen()) return
        val form = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(24), dp(24), dp(20))
        }
        val titleView = TextView(this).apply {
            text = getString(R.string.edit_account)
            textSize = 20f
            typeface = context.spaceGrotesk(bold = true)
            setTextColor(ThemeManager.color(context, R.color.ky_heading))
            setPadding(0, 0, 0, dp(4))
        }
        val subtitleView = TextView(this).apply {
            text = entry.title
            textSize = 14f
            setTextColor(ThemeManager.color(context, R.color.ky_muted))
            setPadding(0, 0, 0, dp(16))
        }
        form.addView(titleView)
        form.addView(subtitleView)

        val titleInput = EditText(this).apply {
            hint = "Account Name (e.g. GitHub)"
            setText(entry.title)
            styleInput(this)
        }
        val secretInput = EditText(this).apply {
            hint = "Secret Key (Base32)"
            noKeyboardLearning()
            styleInput(this)
            onlyForAccessibilityTools()
            visibility = View.GONE // and empty, until the person asks for it
        }
        val showSecret = secondaryButton(getString(R.string.show_secret)).apply {
            setOnClickListener {
                if (!vaultOpen()) return@setOnClickListener
                secretInput.setText(entry.secretBase32)
                secretInput.visibility = View.VISIBLE
                visibility = View.GONE
            }
        }
        val urlInput = EditText(this).apply {
            hint = "Website (URL) (optional)"
            setText(entry.url.orEmpty())
            styleInput(this)
        }
        val notesInput = EditText(this).apply {
            hint = "Notes (optional)"
            minLines = 3
            gravity = Gravity.TOP
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_CAP_SENTENCES or InputType.TYPE_TEXT_FLAG_MULTI_LINE
            setText(entry.notes.orEmpty())
            styleInput(this)
        }
        form.addView(titleInput, fullWidthParams(bottom = 10))
        form.addView(showSecret, fullWidthParams(bottom = 10))
        form.addView(secretInput, fullWidthParams(bottom = 10))
        form.addView(urlInput, fullWidthParams(bottom = 10))
        form.addView(notesInput, fullWidthParams(bottom = 18))

        var dialog: AlertDialog? = null

        val actions = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.END
        }
        val btnCancel = ghostButton("Cancel").apply {
            setOnClickListener { dialog?.dismiss() }
        }
        val btnSave = primaryButton("Save").apply {
            setPadding(dp(24), 0, dp(24), 0)
            setOnClickListener {
                val title = titleInput.text.toString().trim()
                val rawSecret = if (secretInput.visibility == View.VISIBLE) secretInput.text.toString() else entry.secretBase32
                val secret = if (rawSecret == entry.secretBase32) entry.secretBase32
                    else rawSecret.trim().replace(" ", "")
                val url = urlInput.text.toString().trim().ifBlank { null }
                val notes = notesInput.text.toString().trim().ifBlank { null }
                if (title.isNotBlank() && secret.isNotBlank()) {
                    val secretChanged = secret != entry.secretBase32
                    runCatching {
                        if (secretChanged) TotpGenerator.requireStrongSecret(secret)
                        entry.copy(title = title, secretBase32 = secret, url = url, notes = notes)
                    }.onSuccess {
                        val saved = changeTotpEntries { entries ->
                            val idx = entries.indexOfFirst { it.id == entry.id }
                            check(idx >= 0) { "the account was deleted in another ${BuildConfig.BRAND_NAME} window" }
                            // Onto the record as stored now: another window may have changed it since this form opened.
                            val current = entries[idx]
                            entries[idx] = current.copy(
                                title = title,
                                secretBase32 = if (secretChanged) secret else current.secretBase32,
                                url = url,
                                notes = notes,
                            )
                        }
                        renderContent()
                        if (saved) dialog?.dismiss()
                    }.onFailure {
                        if (it is WeakTotpSecretException) {
                            secretInput.error = getString(R.string.totp_secret_too_short)
                            secretInput.requestFocus()
                        } else Toast.makeText(this@MainActivity, it.message ?: "Invalid entry", Toast.LENGTH_SHORT).show()
                    }
                } else {
                    Toast.makeText(this@MainActivity, "Account name and secret key are required", Toast.LENGTH_SHORT).show()
                }
            }
        }
        actions.addView(btnCancel)
        actions.addView(btnSave, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { marginStart = dp(8) })
        form.addView(actions)

        val scrollView = ScrollView(this).apply {
            clipToPadding = false
            addView(form)
        }

        dialog = AlertDialog.Builder(this)
            .setView(scrollView)
            .showKyDialog()
    }

    private fun showEditOrDeleteTotpDialog(entry: TotpEntry) {
        if (!vaultOpen()) return
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(24), dp(24), dp(20))
        }
        val titleView = TextView(this).apply {
            text = entry.title
            textSize = 20f
            typeface = context.spaceGrotesk(bold = true)
            setTextColor(ThemeManager.color(context, R.color.ky_heading))
            setPadding(0, 0, 0, dp(4))
        }
        container.addView(titleView)

        entry.url?.let { url ->
            val urlView = TextView(this).apply {
                text = url
                textSize = 13f
                setTextColor(ThemeManager.color(context, R.color.ky_muted))
                setPadding(0, 0, 0, dp(4))
            }
            container.addView(urlView)
        }

        entry.notes?.let { notes ->
            val notesView = TextView(this).apply {
                text = notes
                textSize = 13f
                setTextColor(ThemeManager.color(context, R.color.ky_muted))
                setPadding(0, dp(4), 0, dp(8))
            }
            container.addView(notesView)
        }

        var dialog: AlertDialog? = null

        val btnEdit = secondaryButton("Edit Entry").apply {
            setOnClickListener {
                dialog?.dismiss()
                showEditTotpDialog(entry)
            }
        }
        val btnDelete = secondaryButton("Delete Entry").apply {
            setTextColor(ThemeManager.color(context, R.color.ky_danger))
            setOnClickListener {
                dialog?.dismiss()
                AlertDialog.Builder(this@MainActivity)
                    .setTitle("Delete ${entry.title}?")
                    .setMessage(branded(R.string.totp_delete_confirm))
                    .setNegativeButton("Cancel", null)
                    .setPositiveButton("Delete") { _, _ ->
                        changeTotpEntries { entries -> entries.removeAll { it.id == entry.id } }
                        renderContent()
                    }
                    .showKyDialog()
            }
        }
        val btnCancel = ghostButton("Cancel").apply {
            setOnClickListener { dialog?.dismiss() }
        }

        container.addView(btnEdit, fullWidthParams(top = 10, bottom = 10))
        container.addView(btnDelete, fullWidthParams(bottom = 6))
        container.addView(btnCancel, fullWidthParams())

        dialog = AlertDialog.Builder(this)
            .setView(container)
            .showKyDialog()
    }

    private fun vaultOpen() = demo || AppLockManager.isUnlocked()

    private fun loadTotpEntries() {
        if (demo) return
        val vaultKey = AppLockManager.getVaultKey() ?: return
        totpEntries = TotpVault.load(vaultFile, vaultKey).toMutableList()
        vaultLoaded = true
        pendingTotpEntry?.let { entry ->
            pendingTotpEntry = null
            if (!changeTotpEntries { it.add(entry) }) toast("Could not save the scanned account. Scan it again.")
        }
    }

    /**
     * Applies [change] to the vault file's list, not this window's copy (another window may have
     * saved since), writes it and keeps the result. If that fails, the list on disk is shown
     * again and false is returned.
     */
    private fun changeTotpEntries(change: (MutableList<TotpEntry>) -> Unit): Boolean {
        if (demo) {
            change(totpEntries)
            return true
        }
        val vaultKey = AppLockManager.getVaultKey()
        if (vaultKey == null || !vaultLoaded) {
            toast("TOTP vault is not open. The change was not saved.")
            return false
        }
        val failure = runCatching {
            val entries = TotpVault.load(vaultFile, vaultKey).toMutableList()
            change(entries)
            TotpVault.save(vaultFile, vaultKey, entries)
            totpEntries = entries
        }.exceptionOrNull() ?: return true
        toast("The change was not saved: ${failure.message ?: "storage error"}")
        runCatching { loadTotpEntries() }.onFailure { lockSensitiveState() }
        return false
    }

    private fun addTotpEntry(entry: TotpEntry): Boolean {
        val saved = changeTotpEntries { it.add(entry) }
        renderContent()
        return saved
    }

    private fun queueTotpEntry(entry: TotpEntry) {
        if (AppLockManager.isUnlocked() || demo) {
            addTotpEntry(entry)
        } else {
            pendingTotpEntry = entry
            Toast.makeText(this, "Unlock to save the scanned TOTP entry.", Toast.LENGTH_SHORT).show()
            renderContent()
        }
    }

    /**
     * The pending Push MFA request: at the top of Vault, or alone on the lock screen. Adds nothing
     * and returns false when none is live.
     */
    private fun renderPendingChallenge(container: LinearLayout, account: PairedAccount?): Boolean {
        val challenge = pendingChallenge ?: return false
        val challengeStore = MfaPushChallengeStore(this)
        if (challengeStore.isExpired(challenge)) {
            pendingChallenge = null
            if (demo) nextDemoPushAt = android.os.SystemClock.elapsedRealtime() + DemoMode.PUSH_INTERVAL_MS else challengeStore.clear(challenge.pairingId, challenge.challengeId)
            return false
        }

        // The request's own pairing answers it; the demo's is the demo account.
        val paired = (if (demo) account else answering(challenge)) ?: return false

        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = cardBackground()
            setPadding(dp(20), dp(20), dp(20), dp(20))
            onlyForAccessibilityTools()
        }
        card.addView(title(if (challenge.purpose == "step_up") "Confirm a sensitive action" else "Sign-in request"))
        card.addView(message(RequestCardText.details(challenge, paired.username)).apply { setPadding(0, dp(4), 0, dp(4)) })
        val expiry = message(RequestCardText.expiry(challengeStore.secondsRemaining(challenge))).apply {
            setTextColor(ThemeManager.color(context, R.color.ky_text))
            fontFeatureSettings = "tnum" // the countdown's width stays still as digits change
        }
        card.addView(expiry)
        card.addView(message("Enter the 2-digit number shown on your computer screen:"))
        if (demo) card.addView(message(getString(R.string.demo_push_hint, challenge.matchDigits)))
        val digits = EditText(this).apply {
            hint = "00"
            inputType = InputType.TYPE_CLASS_NUMBER
            filters = arrayOf(InputFilter.LengthFilter(2))
            imeOptions = EditorInfo.IME_ACTION_DONE or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
            setSingleLine(true)
            styleInput(this)
            gravity = Gravity.CENTER
            textSize = 24f
        }
        val approve = approve@{
            // The countdown can reach 0 between ticks; an expired request is never answered.
            if (challengeStore.isExpired(challenge)) return@approve
            val selected = digits.text.toString().trim()
            if (demo) answerDemoChallenge(challenge, approve = true, selected) else respondToChallenge(challenge, paired, approve = true, selected)
        }
        digits.setOnEditorActionListener { _, actionId, _ ->
            (actionId == EditorInfo.IME_ACTION_DONE).also { if (it) approve() }
        }
        card.addView(digits)
        val approveButton = primaryButton("Approve request").apply {
            layoutParams = fullWidthParams(bottom = 8)
            setOnClickListener { approve() }
        }
        card.addView(approveButton)
        requestCountdown = RequestCountdown(challenge, expiry, approveButton)

        val btnDeny = secondaryButton("Deny request").apply {
            layoutParams = fullWidthParams(bottom = 8)
            setTextColor(ThemeManager.color(context, R.color.ky_danger))
            setOnClickListener { if (demo) answerDemoChallenge(challenge, approve = false, "") else respondToChallenge(challenge, paired, approve = false, "") }
        }
        card.addView(btnDeny)
        container.addView(card, fullWidthParams(bottom = 16))
        // Android scrolls only to the field itself; whoever types the number needs both answers in view too.
        fun showAnswers() = card.post {
            if (digits.hasFocus()) card.requestRectangleOnScreen(Rect(0, digits.top, card.width, btnDeny.bottom), true)
        }
        ViewCompat.setOnApplyWindowInsetsListener(card) { _, insets -> insets.also { showAnswers() } }
        digits.setOnFocusChangeListener { _, _ -> showAnswers() }
        if (digits.requestFocus()) {
            digits.post { getSystemService(InputMethodManager::class.java).showSoftInput(digits, 0) }
        }
        return true
    }

    /** Counts the shown request down; at 0 it reads "Expired" and Approve is disabled until the next render drops it. */
    private fun updateRequestCountdown() {
        val countdown = requestCountdown ?: return
        val seconds = MfaPushChallengeStore(this).secondsRemaining(countdown.challenge)
        countdown.expiry.text = RequestCardText.expiry(seconds)
        // On the lock screen nothing else would drop the card, and it stands above the unlock controls.
        if (seconds <= 0 && !demo && !AppLockManager.isUnlocked()) return renderContent()
        if (seconds <= 0 && countdown.approve.isEnabled) {
            countdown.approve.isEnabled = false
            countdown.approve.alpha = 0.5f // the custom background has no disabled state of its own
        }
    }

    private fun startDemo() {
        lockSensitiveState()
        pendingChallenge = null
        pendingReviewPairing = null
        demo = true
        demoLocked = false
        activeTab = Tab.VAULT
        nextDemoPushAt = android.os.SystemClock.elapsedRealtime() + 3_000
        renderContent()
    }

    private fun exitDemo() {
        demo = false
        demoLocked = false
        pendingChallenge = null
        lockSensitiveState()
        renderContent()
        prepareUnifiedPushForPairing()
    }

    /** Raises a fake sign-in request while the demo is on screen. */
    private fun simulateDemoPush() {
        if (!demo || pendingChallenge != null || !lifecycle.currentState.isAtLeast(androidx.lifecycle.Lifecycle.State.RESUMED)) return
        if (android.os.SystemClock.elapsedRealtime() < nextDemoPushAt) return
        pendingChallenge = DemoMode.challenge(System.currentTimeMillis())
        Toast.makeText(this, getString(R.string.demo_push_received), Toast.LENGTH_SHORT).show()
        renderContent()
    }

    private fun answerDemoChallenge(challenge: MfaChallenge, approve: Boolean, selectedDigit: String) {
        val result = when {
            MfaPushChallengeStore(this).isExpired(challenge) -> "Sign-in request expired"
            !approve -> "Sign-in Denied"
            selectedDigit == challenge.matchDigits -> "Sign-in Approved"
            else -> "Wrong number. Sign-in Denied"
        }
        pendingChallenge = null
        nextDemoPushAt = android.os.SystemClock.elapsedRealtime() + DemoMode.PUSH_INTERVAL_MS
        Toast.makeText(this, result, Toast.LENGTH_SHORT).show()
        renderContent()
    }

    /** The pairings whose outcome is unknown, one per server and account: its newest attempt. */
    private fun pendingPairings(): List<PendingPairing> =
        if (registering) emptyList() else store.pending().distinctBy { it.id to it.userId }

    /** Says that [pending] isn't confirmed, and how to finish or remove it. */
    private fun pendingCard(pending: PendingPairing): LinearLayout {
        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = cardBackground()
            setPadding(dp(20), dp(16), dp(20), dp(16))
        }
        val stored = store.accounts().any { it.id == pending.id && it.deviceId == pending.deviceId }
        val text = branded(when {
            stored -> R.string.re_pair_unconfirmed
            pending.deviceId != null -> R.string.pairing_unconfirmed_known
            else -> R.string.pairing_unconfirmed
        })
        card.addView(title("Not confirmed yet"))
        val named = serverName(pending.serverUrl) + plainUserId(pending.userId)?.let { ", user ID $it" }.orEmpty()
        card.addView(statusMessage(Status.WARNING, "$named\n$text"))
        if (pending.deviceId != null) {
            card.addView(primaryButton("Check again").apply {
                setOnClickListener { checkPairing(pairingCheck().questions(pending.id, pending.deviceId)) }
            }, fullWidthParams(bottom = 8))
        }
        card.addView(secondaryButton("Pair again").apply { setOnClickListener { requestPairing() } }, fullWidthParams(bottom = 8))
        card.addView(secondaryButton("Remove unconfirmed pairing").apply {
            setTextColor(ThemeManager.color(context, R.color.ky_danger))
            setOnClickListener {
                val attempts = store.pending(pending.id).filter { it.userId == pending.userId } // not one begun while the question shows
                AlertDialog.Builder(this@MainActivity)
                    .setTitle("Remove unconfirmed pairing")
                    .setMessage(branded(if (stored) R.string.remove_pending_kept else R.string.remove_pending))
                    .setNegativeButton("Cancel", null)
                    .setPositiveButton("Remove") { _, _ -> removePending(attempts.map { it.keyId }) }
                    .showKyDialog()
            }
        }, fullWidthParams())
        return card
    }

    /** The person gives up the pending attempts with [keyIds]: those keys go, and a stored pairing there stays as it is. */
    private fun removePending(keyIds: List<String>) {
        if (!pairingInProgress.compareAndSet(false, true)) return toast(ACCOUNT_BUSY)
        runCatching {
            store.dropPending(keyIds)
            finishRemovals()
        }.onFailure { toast(it.message ?: "The pairing could not be removed.") }
        pairingInProgress.set(false)
        pairingError = null
        pendingChallenge = storedChallenge()
        renderContent()
    }

    /** What removed and unfinished pairings left behind. Not during a pairing. */
    private fun finishRemovals() {
        runCatching { SecurityWipe.finishRemovals(this) }
        runCatching { PairingAttempt(store, PushStore(this)).cleanUp() }
    }

    private fun pairingCheck() = PairingCheck(store, PushStore(this))

    /** This window, or the one now on screen if this one was recreated meanwhile, as by turning the phone. */
    private fun presentWindow(): MainActivity = takeUnless { it.isFinishing || it.isDestroyed } ?: currentWindow() ?: this

    /**
     * Asks the server which of [questions]' keys it holds, one prompt for each. Only ever after the
     * person's own tap. [then] runs on the window that is present by then, so it opens nothing on an old one.
     */
    private fun checkPairing(questions: List<PairingCheck.Question>, then: MainActivity.(PairingCheck.Outcome) -> Unit = { showCheckOutcome(it) }) {
        if (questions.isEmpty()) return renderContent()
        val others = pairingCheck().replaced(questions)
        if (others.isEmpty()) return runCheck(questions, others, then)
        AlertDialog.Builder(this)
            .setTitle(branded(R.string.pairing_title))
            .setMessage(replacingOthers(others))
            .setNegativeButton("Cancel") { _, _ -> then(this, PairingCheck.Outcome.Cancelled) }
            .setOnCancelListener { then(this, PairingCheck.Outcome.Cancelled) }
            .setPositiveButton("Replace") { _, _ -> runCheck(questions, others, then) }
            .showKyDialog()
            .getButton(DialogInterface.BUTTON_NEGATIVE)?.requestFocus()
    }

    private fun runCheck(questions: List<PairingCheck.Question>, agreed: List<OtherPerson>, then: MainActivity.(PairingCheck.Outcome) -> Unit) {
        val check = pairingCheck()
        check.run(questions, { question, answer -> presentWindow().askServer(check, question, answer) }, agreed) { outcome ->
            with(presentWindow()) {
                val asked = questions.first().account
                // A request to a device this phone no longer is can't be answered.
                if (outcome is PairingCheck.Outcome.Confirmed || (outcome is PairingCheck.Outcome.NotPaired && !outcome.kept)) {
                    val requests = MfaPushChallengeStore(this)
                    requests.load(asked.id)?.let { if (answering(it) == null) requests.clear(asked.id, it.challengeId) }
                }
                pendingChallenge = storedChallenge()
                if (outcome is PairingCheck.Outcome.Confirmed) {
                    pairingError = null
                    runCatching { KyIdentityAccount.sync(this, store.accounts()) }
                    if (answerAddAccountIfPossible(outcome.account)) return@run
                }
                if (isDestroyed) return@run
                renderContent()
                then(this, outcome)
            }
        }
    }

    private fun showCheckOutcome(outcome: PairingCheck.Outcome) {
        if (outcome is PairingCheck.Outcome.Confirmed) return toast("Pairing with ${serverName(outcome.account)} confirmed")
        outcome.notice()?.let { (title, message) -> notice(title, message) }
    }

    /** Never during a registration: looks before the prompt, and again after it. */
    private fun askServer(running: PairingCheck, question: PairingCheck.Question, answer: (KeyAnswer) -> Unit) {
        if (pairingInProgress.get()) {
            toast(ACCOUNT_BUSY)
            return answer(KeyAnswer.CANCELLED)
        }
        val account = question.account
        val credential = question.credential ?: return answer(KeyAnswer.UNKNOWN)
        if (isFinishing || isDestroyed) return answer(KeyAnswer.CANCELLED)
        val issuedAt = System.currentTimeMillis()
        val message = runCatching { PushRefreshClient.message(account.serverUrl, account.deviceId, issuedAt, credential) }
            .getOrElse { return answer(KeyAnswer.UNKNOWN) }
        val signature = runCatching { DeviceSigningKey.initSignature(account.keyId) }
            .getOrElse { return answer(if (it is DeviceKeyGone) KeyAnswer.KEY_GONE else KeyAnswer.UNKNOWN) }
        VaultUnlockPrompt.showForSignature(this, "Check pairing with ${serverName(account)}", signature, onAuthenticated = { authenticated ->
            // Held until the answer is in, then released for its settling on this thread, where pairings are claimed.
            if (!pairingInProgress.compareAndSet(false, true)) {
                toast(ACCOUNT_BUSY)
                return@showForSignature answer(KeyAnswer.CANCELLED)
            }
            val signed = runCatching {
                check(running.undisturbed()) { "a registration began during the prompt" }
                DeviceSigningKey.sign(message, authenticated)
            }.getOrElse {
                pairingInProgress.set(false)
                return@showForSignature answer(KeyAnswer.UNKNOWN)
            }
            Thread {
                val result = PushRefreshClient().ask(account.serverUrl, account.deviceId, credential, issuedAt, signed)
                runOnUiThread {
                    pairingInProgress.set(false)
                    answer(result)
                }
            }.start()
        }, onFailed = {
            toast("Unlock required: $it")
            answer(KeyAnswer.CANCELLED)
        })
    }

    private fun renderPushBanner(container: LinearLayout, account: PairedAccount, named: Boolean) {
        val push = PushStore(this)
        val broken = push.broken(account.id)
        if (!push.refreshPending(account.id) && broken == null) return
        val banner = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = cardBackground()
            setPadding(dp(20), dp(16), dp(20), dp(16))
        }
        val paused = if (named) "Sign-in requests from ${serverName(account)} paused" else "Sign-in requests paused"
        banner.addView(statusMessage(Status.WARNING, listOfNotNull(paused, broken).joinToString("\n")))
        banner.addView(primaryButton("Reconnect").apply {
            setOnClickListener { reconnectPush(account) }
        }, fullWidthParams())
        container.addView(banner, fullWidthParams(bottom = 16))
    }

    /** Someone who unlocks with a fingerprint would otherwise never move the PIN's keys (see [AppLockManager.pinNeedsRenewal]). */
    private fun renderPinRenewal(container: LinearLayout) {
        if (!AppLockManager.isPinEnabled(this) || !AppLockManager.pinNeedsRenewal(this)) return
        container.addView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = cardBackground()
            setPadding(dp(20), dp(16), dp(20), dp(16))
            addView(statusMessage(Status.WARNING, branded(R.string.pin_renewal)))
            addView(primaryButton(getString(R.string.pin_renewal_action)).apply { setOnClickListener { showSetPinDialog() } }, fullWidthParams())
        }, fullWidthParams(bottom = 16))
    }

    /** A request arrived that this phone's clock speaks against. Nothing else would explain why it never showed. */
    private fun renderClockNotice(container: LinearLayout) {
        if (demo || !MfaPushChallengeStore(this).clockNotice || (store.accounts().isEmpty() && store.pending().isEmpty())) return
        container.addView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = cardBackground()
            setPadding(dp(20), dp(16), dp(20), dp(16))
            addView(title(getString(R.string.clock_notice_title)))
            addView(statusMessage(Status.WARNING, getString(R.string.clock_notice)))
            addView(primaryButton(getString(R.string.clock_settings)).apply {
                setOnClickListener {
                    runCatching { startActivity(Intent(android.provider.Settings.ACTION_DATE_SETTINGS)) }
                        .onFailure { toast(getString(R.string.clock_settings_missing)) }
                }
            }, fullWidthParams(bottom = 6))
            addView(ghostButton(getString(R.string.clock_notice_close)).apply {
                setOnClickListener { IncomingPush.closeClockNotice(this@MainActivity) } // the store's observer renders again
            }, fullWidthParams())
        }, fullWidthParams(bottom = 16))
    }

    private fun reconnectPush(account: PairedAccount) {
        // The same request, but first with the key the server may have switched to.
        pairingCheck().questions(account.id, account.deviceId).let { if (it.isNotEmpty()) return checkPairing(it) }
        val push = PushStore(this)
        if (push.transport == PushCredential.UNIFIED_PUSH) {
            val credential = push.unifiedPushCredential(account.id)
            if (credential != null) {
                refreshPush(account, credential)
            } else {
                registerUnifiedPush(listOf(account.id)) { toast(it ?: getString(R.string.push_waiting_for_distributor)) }
            }
            return
        }
        Thread {
            // A pairing made before KyAuth sent FCM keys gets them here, upgrading it to sealed pushes.
            val credential = ChannelPush.fcmCredential().mapCatching { it.withKeys(push.fcmKeysForRefresh(account.id)) }
            runOnUiThread {
                credential.onSuccess { refreshPush(account, it) }
                    .onFailure { toast(it.message ?: "Firebase is unavailable") }
            }
        }.start()
    }

    /** One prompt signs the refresh; the registered credential changes only after KyIdentity's 2xx. */
    private fun refreshPush(account: PairedAccount, credential: PushCredential) {
        val issuedAt = System.currentTimeMillis()
        val message = runCatching { PushRefreshClient.message(account.serverUrl, account.deviceId, issuedAt, credential) }
            .getOrElse { return toast("This pairing cannot reconnect. Unpair ${BuildConfig.BRAND_NAME}, then pair it again.") }
        val signature = runCatching { DeviceSigningKey.initSignature(account.keyId) }
            .getOrElse { return toast(keyProblem(it)) }
        VaultUnlockPrompt.showForSignature(this, "Reconnect sign-in requests", signature, onAuthenticated = { authenticated ->
            val signed = runCatching { DeviceSigningKey.sign(message, authenticated) }
                .getOrElse { return@showForSignature toast(keyProblem(it)) }
            Thread {
                val result = PushRefreshClient().refresh(account.serverUrl, account.deviceId, credential, issuedAt, signed)
                runOnUiThread {
                    result.onSuccess {
                        val push = PushStore(this)
                        push.markRegistered(account.id, credential)
                        // Once no server pushes over FCM, the FCM token has no use left.
                        if (credential.transport == PushCredential.UNIFIED_PUSH &&
                            store.accounts().none { push.registered(it.id)?.transport == PushCredential.FCM } && !push.fcmOffered()
                        ) {
                            ChannelPush.forget()
                            push.forgetFcm()
                        }
                        toast("Sign-in requests reconnected")
                    }.onFailure { toast(it.message ?: "Reconnecting failed") }
                    renderContent()
                }
            }.start()
        }, onFailed = { toast("Unlock required: $it") })
    }

    private fun registerUnifiedPush(instances: Collection<String>, onResult: (String?) -> Unit) =
        UnifiedPushRegistrar.register(this, instances, { it.showKyDialog() }, onResult)

    /** What to tell the user when the device key can't sign: only a key that is certainly gone means pairing again. */
    private fun keyProblem(e: Throwable) = if (e is DeviceKeyGone) {
        "This phone's device key is gone. Unpair ${BuildConfig.BRAND_NAME}, then pair it again."
    } else {
        "This phone could not use its device key just now. Try again."
    }

    private fun toast(text: String) = Toast.makeText(this, text, Toast.LENGTH_LONG).show()

    /** A keyboard must not suggest, learn or sync a TOTP secret or pairing token. */
    private fun EditText.noKeyboardLearning() {
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
        imeOptions = imeOptions or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
    }

    /** Signs and sends one answer. The device key's own prompt is the only authentication. */
    private fun respondToChallenge(challenge: MfaChallenge, account: PairedAccount, approve: Boolean, digits: String) {
        // A mistyped number would be a denial at the server, so it never reaches the prompt.
        if (approve && !TWO_DIGITS.matches(digits)) {
            Toast.makeText(this, "Enter the 2-digit number shown on your computer screen.", Toast.LENGTH_SHORT).show()
            return
        }
        // Answers go to the request's own pairing only, and only while the request is still stored:
        // one answered from another activity instance, or left from an earlier pairing, is dropped.
        val challengeStore = MfaPushChallengeStore(this)
        if (challenge.pairingId != account.id || challenge.serverUrl.trim() != account.serverUrl.trim()) {
            challengeStore.clear(challenge.pairingId, challenge.challengeId)
        }
        if (!mayAnswer(challenge, account)) {
            pendingChallenge = storedChallenge() // whatever is still open, possibly a newer request
            renderContent()
            return
        }
        // Only the key the server holds can answer, so an unconfirmed pairing is settled first.
        val questions = pairingCheck().questions(account.id, account.deviceId, first = challenge.sealedToKey)
        if (questions.isNotEmpty()) {
            return checkPairing(questions) { outcome ->
                if (outcome is PairingCheck.Outcome.Confirmed) respondToChallenge(challenge, outcome.account, approve, digits) else showCheckOutcome(outcome)
            }
        }
        val payload = runCatching {
            MfaMessage.formatPayload(
                MfaMessage.origin(account.serverUrl), requireNotNull(account.userId), account.deviceId,
                challenge.challengeId, challenge.purpose, challenge.expiresAtEpochMs, approve, digits,
            )
        }.getOrElse {
            Toast.makeText(this, "This pairing cannot answer the request. Unpair ${BuildConfig.BRAND_NAME}, then pair it again.", Toast.LENGTH_LONG).show()
            return
        }
        val sig = runCatching { DeviceSigningKey.initSignature(account.keyId) }.getOrElse {
            toast(keyProblem(it))
            return
        }
        VaultUnlockPrompt.showForSignature(
            this,
            RequestCardText.prompt(challenge, approve, digits),
            sig,
            description = RequestCardText.details(challenge, account.username),
            onAuthenticated = { authedSig ->
                // Answered, removed or paired again while the prompt showed.
                if (!mayAnswer(challenge, account) || pairingCheck().questions(account.id, account.deviceId).isNotEmpty()) {
                    toast(PAIRINGS_CHANGED)
                    pendingChallenge = storedChallenge()
                    if (!isDestroyed) renderContent()
                    return@showForSignature
                }
                val signature = runCatching { DeviceSigningKey.sign(payload, authedSig) }.getOrElse {
                    toast(keyProblem(it))
                    return@showForSignature
                }
                Thread {
                    val result = MfaResponseClient().respond(
                        serverUrl = account.serverUrl,
                        challengeId = challenge.challengeId,
                        deviceId = account.deviceId,
                        selectedDigits = digits,
                        approve = approve,
                        signature = signature,
                    )
                    onAnswerResult(result, challenge)
                }.start()
            },
            onFailed = { Toast.makeText(this, "Unlock required: $it", Toast.LENGTH_SHORT).show() },
        )
    }

    /** On the thread that asked the server. */
    private fun onAnswerResult(result: MfaResponseResult, challenge: MfaChallenge) {
        // Before the UI hop: an activity recreated mid-request must not see the request as open.
        if (result !is MfaResponseResult.Error) MfaPushChallengeStore(applicationContext).clear(challenge.pairingId, challenge.challengeId)
        runOnUiThread {
            if (isDestroyed) return@runOnUiThread
            when (result) {
                is MfaResponseResult.Success -> onAnswerAccepted(result.approved)
                MfaResponseResult.Ended -> {
                    pendingChallenge = storedChallenge()
                    toast(getString(R.string.request_ended))
                    renderContent()
                }
                is MfaResponseResult.Error -> {
                    toast(result.message)
                    renderContent()
                }
            }
        }
    }

    // ==========================================
    // Settings & Security
    // ==========================================

    private fun renderSettingsTab(container: LinearLayout, account: PairedAccount?) {
        renderClockNotice(container)
        val sections = mutableListOf<View>()

        val appearanceSection = settingsCard()
        appearanceSection.addView(title("Appearance"))
        appearanceSection.addView(settingsRow(getString(R.string.theme_label), ThemeManager.pairName(this)) { showThemePicker() })
        appearanceSection.addView(settingsRow(getString(R.string.theme_mode_label), ThemeManager.mode(this).label) { showThemeModePicker() })
        sections.add(appearanceSection)

        if (demo) {
            val demoSection = settingsCard()
            demoSection.addView(title(getString(R.string.demo_title)))
            demoSection.addView(message(branded(R.string.demo_settings_message)))
            demoSection.addView(primaryButton(getString(R.string.demo_exit)).apply {
                setOnClickListener { exitDemo() }
            }, fullWidthParams())
            sections.add(demoSection)
            sections.add(aboutSection())
            addAdaptiveCards(container, sections)
            return
        }

        val pending = pendingPairings()
        sections.addAll(pending.map(::pendingCard))
        if ((account != null || pending.isNotEmpty()) && !NotificationAccess.shown(this)) sections.add(notificationsOffSection())
        if (account == null) {
            sections.add(settingsCard().apply {
                addView(title(BuildConfig.IDENTITY_NAME))
                addView(message(branded(R.string.pair_with_kyidentity_message)))
                addView(primaryButton(branded(R.string.pair_with_kyidentity)).apply {
                    setOnClickListener { requestPairing() }
                }, fullWidthParams())
            })
        } else {
            val accountCards = store.accounts().map { accountSection(it) }
            sections.addAll(accountCards)
            // In the last account's card, not a card of its own.
            (accountCards.lastOrNull() ?: settingsCard().also(sections::add)).addView(
                primaryButton("Add ${BuildConfig.IDENTITY_NAME} server").apply {
                    setOnClickListener { requestPairing() }
                },
                // A blank line between it and the account's own Unpair button.
                fullWidthParams(top = 12),
            )
            sections.add(pushDeliverySection())
        }

        val securitySection = settingsCard()
        securitySection.addView(title("Security & App Lock"))
        val pinSwitch = Switch(this).apply {
            text = getString(R.string.enable_pin)
            isChecked = AppLockManager.isPinEnabled(this@MainActivity)
            setTextColor(ThemeManager.color(context, R.color.ky_text))
            setOnCheckedChangeListener { _, isChecked ->
                if (isChecked && (!AppLockManager.hasPinSet(this@MainActivity) || AppLockManager.pinNeedsRenewal(this@MainActivity))) {
                    showSetPinDialog()
                } else {
                    switchPin(isChecked)
                }
            }
        }
        securitySection.addView(secondaryButton("Auto-lock after ${idleMinutes()} minutes").apply {
            setOnClickListener {
                AlertDialog.Builder(this@MainActivity).setTitle("Auto-lock when inactive")
                    .setItems(IdleLock.minutes.map { "$it minutes" }.toTypedArray()) { _, index ->
                        idlePreferences.edit().putInt("idle_lock_minutes", IdleLock.minutes[index]).apply()
                        AppLockManager.idleLock.reset()
                        renderContent()
                    }.showKyDialog()
            }
        }, fullWidthParams(bottom = 8))
        securitySection.addView(pinSwitch)
        securitySection.addView(message(branded(R.string.enable_pin_explained)))

        val btnChangePin = secondaryButton(getString(R.string.change_pin)).apply {
            setOnClickListener { showSetPinDialog() }
        }
        securitySection.addView(btnChangePin, fullWidthParams())

        securitySection.addView(message("Auto-wipe policy: After 5 consecutive failed PIN attempts, all vault keys, accounts, and pairing data will be automatically wiped."))
        sections.add(securitySection)

        sections.add(aboutSection())

        addAdaptiveCards(container, sections)
    }

    private fun accountSection(account: PairedAccount): LinearLayout {
        val accountSection = settingsCard()
        accountSection.addView(title(serverName(account)))
        accountSection.addView(message("Server: ${account.serverUrl}\nDevice ID: ${account.deviceId}\nDevice Name: ${account.deviceName}\nUser ID: ${account.userId ?: "N/A"}"))

        val systemAccount = KyIdentityAccount.of(this, account)
        val signOnState = when {
            !account.canSignOn -> "Suite app sign-in: off for this device (turn it on at the ${BuildConfig.IDENTITY_NAME} devices page, then unpair this phone and pair it again)"
            systemAccount != null -> "Suite app sign-in: on. ${BuildConfig.MAIL_NAME} and other suite apps can use this account."
            else -> "Suite app sign-in: account missing"
        }
        accountSection.addView(when {
            !account.canSignOn -> message(signOnState)
            systemAccount != null -> statusMessage(Status.SUCCESS, signOnState)
            else -> statusMessage(Status.WARNING, signOnState)
        })
        accountSection.addView(message(attestationSummary(account.attestedLevel, account.bootState, account.attestationReason) { branded(it) }))
        accountSection.addView(pushStatus(account))
        // Always there: only the server knows whether its requests still find this phone.
        accountSection.addView(secondaryButton(getString(R.string.push_reconnect)).apply {
            setOnClickListener { reconnectPush(account) }
        }, fullWidthParams(bottom = 8))
        if (account.canSignOn && systemAccount == null) {
            accountSection.addView(secondaryButton("Restore system account").apply {
                setOnClickListener {
                    val ok = runCatching { KyIdentityAccount.sync(this@MainActivity, store.accounts()) }.getOrDefault(false)
                    if (!ok) Toast.makeText(this@MainActivity, "Could not restore the system account", Toast.LENGTH_LONG).show()
                    renderContent()
                }
            }, fullWidthParams())
        }

        val btnUnpair = secondaryButton(getString(R.string.unpair_account)).apply {
            setTextColor(ThemeManager.color(context, R.color.ky_danger))
            setOnClickListener {
                AlertDialog.Builder(this@MainActivity)
                    .setTitle("Unpair Device")
                    .setMessage(branded(R.string.unpair_confirm))
                    .setNegativeButton("Cancel", null)
                    .setPositiveButton("Unpair") { _, _ -> unpairIdentity(account) }
                    .showKyDialog()
            }
        }
        accountSection.addView(btnUnpair, fullWidthParams())

        return accountSection
    }

    private fun notificationsOffSection() = settingsCard().apply {
        addView(title(getString(R.string.notifications_off_title)))
        addView(statusMessage(Status.WARNING, branded(R.string.notifications_off)))
        addView(primaryButton(getString(R.string.notifications_allow)).apply {
            setOnClickListener { NotificationAccess.openSettings(this@MainActivity) }
        }, fullWidthParams())
    }

    private fun aboutSection() = settingsCard().apply {
        addView(title("About"))
        addView(message("${BuildConfig.BRAND_NAME} v${BuildConfig.VERSION_NAME}"))
        addView(secondaryButton("About ${BuildConfig.BRAND_NAME}").apply {
            setOnClickListener { showAboutDialog(this@MainActivity) }
        }, fullWidthParams())
    }

    /** [account]'s sign-in request delivery: the app's transport as this pairing sees it. */
    private fun pushStatus(account: PairedAccount): View {
        val push = PushStore(this)
        val id = account.id
        val unifiedPush = push.transport == PushCredential.UNIFIED_PUSH
        val status = when {
            !unifiedPush -> "Firebase"
            push.broken(id) != null -> "UnifiedPush: ${push.broken(id)}"
            push.unifiedPushCredential(id) == null -> "UnifiedPush: waiting for a distributor"
            else -> "UnifiedPush via ${UnifiedPushRegistrar.distributor(this) ?: "unknown distributor"}"
        }
        val statusText = if (push.refreshPending(id)) "$status\nPaused until you reconnect." else status
        val statusKind = when {
            unifiedPush && push.broken(id) != null -> Status.DANGER
            push.refreshPending(id) || (unifiedPush && push.unifiedPushCredential(id) == null) -> Status.WARNING
            else -> null
        }
        return statusKind?.let { statusMessage(it, statusText) } ?: message(statusText)
    }

    /** The app's sign-in request delivery: one transport and distributor for every pairing; each pairing's state is on its card. */
    private fun pushDeliverySection(): View {
        val unifiedPush = PushStore(this).transport == PushCredential.UNIFIED_PUSH
        val section = settingsCard()
        section.addView(title("Sign-in request delivery"))
        section.addView(message(if (unifiedPush) "UnifiedPush via ${UnifiedPushRegistrar.distributor(this) ?: "unknown distributor"}" else "Firebase"))
        if (unifiedPush) {
            section.addView(secondaryButton("Choose distributor").apply {
                setOnClickListener { UnifiedPushRegistrar.pick(this@MainActivity, pairingIds()) { it?.let(::toast); renderContent() } }
            }, fullWidthParams(bottom = 8))
        }
        if (BuildConfig.HAS_FCM) {
            section.addView(secondaryButton(if (unifiedPush) "Use Firebase" else "Use UnifiedPush").apply {
                setOnClickListener { if (unifiedPush) selectFirebase() else selectUnifiedPush() }
            }, fullWidthParams())
        }
        return section
    }

    private fun selectUnifiedPush() = registerUnifiedPush(pairingIds()) { failure ->
        if (failure != null) return@registerUnifiedPush toast(failure)
        val push = PushStore(this)
        push.transport = PushCredential.UNIFIED_PUSH
        pairingIds().filter { push.registered(it)?.transport != PushCredential.UNIFIED_PUSH }.forEach(push::markRefreshPending)
        renderContent()
    }

    private fun selectFirebase() {
        val push = PushStore(this)
        val ids = pairingIds()
        // Stored first: once an instance is gone, only this says that its pairing must reconnect.
        if (!ids.filter { push.registered(it)?.transport != PushCredential.FCM }.all(push::markRefreshPending)) {
            return toast("This phone could not save the change. Try again.")
        }
        push.transport = PushCredential.FCM
        ids.forEach {
            UnifiedPushRegistrar.unregister(this, it)
            push.forgetUnifiedPush(it) // the connector reports no onUnregistered for an explicit unregister
        }
        renderContent()
    }

    private fun pairingIds() = store.accounts().map { it.id }

    /** The switch goes back, and the person hears why, when the change was refused. */
    private fun switchPin(on: Boolean) {
        runCatching { if (on) AppLockManager.enablePin(this) else AppLockManager.disablePin(this) }.onFailure {
            renderContent()
            if (on) toast(it.message ?: "The PIN could not be switched on.")
            else notice(getString(R.string.pin_stays_on_title), getString(R.string.pin_stays_on, it.message ?: it.javaClass.simpleName))
        }
    }

    private fun showSetPinDialog() {
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 24, 48, 24)
        }
        val pinInput = EditText(this).apply {
            hint = "New PIN (${PinPolicy.MIN_LENGTH}-${PinPolicy.MAX_LENGTH} digits)"
            onlyForAccessibilityTools()
            inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
            styleInput(this)
        }
        val repeatInput = EditText(this).apply {
            hint = "Repeat new PIN"
            onlyForAccessibilityTools()
            inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
            styleInput(this)
        }
        container.addView(pinInput)
        container.addView(repeatInput, fullWidthParams(top = 10))

        AlertDialog.Builder(this)
            .setTitle(getString(R.string.change_pin))
            .setView(container)
            .setOnCancelListener { renderContent() }
            .setNegativeButton("Cancel") { _, _ -> renderContent() }
            .setPositiveButton("Set PIN") { _, _ ->
                val pin = pinInput.text.toString().trim()
                val validation = PinPolicy.validate(pin)
                // Five wrong PINs erase everything, so a typo must never become the PIN.
                if (pin != repeatInput.text.toString().trim()) {
                    Toast.makeText(this, "The PINs do not match. The PIN was not changed.", Toast.LENGTH_LONG).show()
                    renderContent()
                } else if (validation is PinPolicy.ValidationResult.Valid) {
                    runCatching { AppLockManager.setupPin(this, pin) }
                        .onSuccess { Toast.makeText(this, "PIN saved successfully", Toast.LENGTH_SHORT).show() }
                        .onFailure { Toast.makeText(this, "PIN not saved: ${it.message}", Toast.LENGTH_LONG).show() }
                    renderContent()
                } else {
                    Toast.makeText(this, (validation as PinPolicy.ValidationResult.Error).message, Toast.LENGTH_LONG).show()
                    renderContent()
                }
            }
            .showKyDialog()
    }

    /** A settings row in the Android pattern: label over the current value; tapping it opens the choices. */
    private fun settingsRow(label: String, value: String, onClick: () -> Unit) = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(0, dp(10), 0, dp(10))
        minimumHeight = dp(56)
        isClickable = true
        isFocusable = true
        contentDescription = "$label: $value"
        addView(TextView(context).apply {
            text = label
            textSize = 16f
            setTextColor(ThemeManager.color(context, R.color.ky_heading))
        })
        addView(TextView(context).apply {
            text = value
            textSize = 14f
            setTextColor(ThemeManager.color(context, R.color.ky_muted))
        })
        setOnClickListener { onClick() }
    }

    private fun showThemePicker() {
        val current = ThemeManager.pairName(this)
        val previews = ThemeManager.pairPreviews()
        showChoiceDialog(getString(R.string.select_theme), ThemeManager.pairNames(), current, { index ->
            val (light, dark) = previews[index]
            LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                listOf(light, dark).forEach { half ->
                    addView(View(context).apply {
                        background = GradientDrawable().apply {
                            shape = GradientDrawable.OVAL
                            setColor(half.bg)
                            setStroke(dp(4), half.accent)
                        }
                    }, LinearLayout.LayoutParams(dp(22), dp(22)).apply { marginEnd = dp(6) })
                }
            }
        }) { ThemeManager.setPair(this, it) }
    }

    private fun showThemeModePicker() {
        val modes = ThemeMode.entries
        showChoiceDialog(getString(R.string.theme_mode_label), modes.map { it.label }, ThemeManager.mode(this).label, { null }) { label ->
            ThemeManager.setMode(this, modes.first { it.label == label })
        }
    }

    /** A choice row: a hairline card, and when selected an accent-soft tint with an accent bar at the start. */
    private fun choiceBackground(isSelected: Boolean): Drawable {
        val row = GradientDrawable().apply {
            setColor(ThemeManager.color(this@MainActivity, if (isSelected) R.color.ky_cyan_dim else R.color.ky_surface))
            cornerRadius = dp(12).toFloat()
            setStroke(dp(1), ThemeManager.color(this@MainActivity, R.color.ky_border))
        }
        if (!isSelected) return row
        val bar = GradientDrawable().apply {
            setColor(ThemeManager.color(this@MainActivity, R.color.ky_cyan))
            cornerRadius = dp(2).toFloat()
        }
        return LayerDrawable(arrayOf(row, bar)).apply {
            setLayerGravity(1, Gravity.START or Gravity.FILL_VERTICAL)
            setLayerWidth(1, dp(3))
            setLayerInsetRelative(1, dp(6), dp(10), 0, dp(10))
        }
    }

    private fun showChoiceDialog(heading: String, names: List<String>, current: String, preview: (Int) -> View?, onPick: (String) -> Unit) {
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(24), dp(24), dp(20))
        }
        val titleView = TextView(this).apply {
            text = heading
            textSize = 20f
            typeface = context.spaceGrotesk(bold = true)
            setTextColor(ThemeManager.color(context, R.color.ky_heading))
            setPadding(0, 0, 0, dp(16))
        }
        container.addView(titleView)

        val listContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }

        var dialog: AlertDialog? = null

        names.forEachIndexed { index, name ->
            val isSelected = name == current
            val item = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(dp(16), dp(12), dp(16), dp(12))
                minimumHeight = dp(48)
                isClickable = true
                isFocusable = true
                contentDescription = if (isSelected) "$name, selected" else name
                background = choiceBackground(isSelected)
                preview(index)?.let { addView(it, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { marginEnd = dp(10) }) }
                addView(TextView(context).apply {
                    text = name
                    textSize = 15f
                    typeface = context.spaceGrotesk(bold = isSelected)
                    setTextColor(ThemeManager.color(context, if (isSelected) R.color.ky_heading else R.color.ky_text))
                }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
                if (isSelected) addView(TextView(context).apply {
                    text = "✓"
                    textSize = 16f
                    typeface = context.spaceGrotesk(bold = true)
                    setTextColor(ThemeManager.color(context, R.color.ky_heading))
                })
                setOnClickListener {
                    onPick(name)
                    dialog?.dismiss()
                    renderContent()
                }
            }
            listContainer.addView(item, fullWidthParams(bottom = 6))
        }

        container.addView(ScrollView(this).apply { addView(listContainer) })

        val btnCancel = ghostButton("Cancel").apply {
            setOnClickListener { dialog?.dismiss() }
        }
        container.addView(btnCancel, fullWidthParams(top = 10))

        dialog = AlertDialog.Builder(this)
            .setView(container)
            .showKyDialog()
    }

    // ==========================================
    // Biometric Authentication Helper
    // ==========================================

    private fun unlockVault(unlock: () -> Boolean, onError: (Throwable?) -> Unit) {
        if (isVaultLoading) return
        val generation = AppLockManager.lockGeneration
        vaultLoadGeneration = generation
        isVaultLoading = true
        renderVaultUnlocking()
        Thread {
            val result = runCatching {
                synchronized(AppLockManager) {
                    check(generation == AppLockManager.lockGeneration)
                    check(unlock())
                }
                val totpKey = checkNotNull(AppLockManager.getVaultKey())
                TotpVault.load(vaultFile, totpKey)
            }
            runOnUiThread {
                if (vaultLoadGeneration != generation) return@runOnUiThread
                vaultLoadGeneration = null
                isVaultLoading = false
                if (generation != AppLockManager.lockGeneration) {
                    renderContent()
                    return@runOnUiThread
                }
                if (!AppLockManager.isUnlocked()) {
                    onError(result.exceptionOrNull())
                    return@runOnUiThread
                }
                result.onSuccess { totp ->
                    totpEntries = totp.toMutableList()
                    vaultLoaded = true
                    pendingTotpEntry?.let { entry ->
                        pendingTotpEntry = null
                        if (!addTotpEntry(entry)) toast("Could not save the scanned account. Scan it again.")
                    }
                    renderContent()
                    // Only the PIN gets here then.
                    if (!getSystemService(KeyguardManager::class.java).isDeviceSecure) toast(branded(R.string.no_screen_lock))
                }.onFailure {
                    lockSensitiveState()
                    if (it is TotpVaultException) {
                        renderContent()
                        toast(VAULT_UNREADABLE)
                    } else {
                        onError(it)
                    }
                }
            }
        }.start()
    }

    private fun renderVaultUnlocking() {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setBackgroundColor(ThemeManager.color(context, R.color.ky_background))
        }
        applyRootPadding(root)
        root.addView(ProgressBar(this))
        root.addView(message("Unlocking vault…"), LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.WRAP_CONTENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(16) })
        setRootContentView(root)
    }

    /**
     * Unlocks the vault. The cipher comes from the prompt itself, so nothing is decrypted unless
     * the framework reports a successful authentication.
     */
    private fun unlockWithPrompt(
        reason: String = "Unlock ${BuildConfig.BRAND_NAME}",
        silent: Boolean = false,
        onError: (String) -> Unit = {},
    ) {
        if (silent && !VaultUnlockPrompt.canAuthenticate(this)) return
        val generation = AppLockManager.lockGeneration
        VaultUnlockPrompt.show(
            activity = this,
            subtitle = reason,
            onAuthenticated = { cipher ->
                if (isDestroyed || generation != AppLockManager.lockGeneration) return@show
                unlockVault(
                    unlock = { AppLockManager.unlockWithBiometrics(this, cipher, vaultFile.exists()) },
                    onError = {
                        renderContent()
                        Toast.makeText(this, "Unlock failed. Use your PIN, or reset ${BuildConfig.BRAND_NAME}.", Toast.LENGTH_LONG).show()
                    },
                )
            },
            onFailed = { if (!silent) onError("Unlock required: $it") },
        )
    }

    private fun authenticateWithBiometrics(
        reason: String = "Unlock ${BuildConfig.BRAND_NAME}",
        silent: Boolean = false,
        onSuccess: () -> Unit = {},
        onError: (String) -> Unit = {},
    ) {
        val generation = AppLockManager.lockGeneration
        val biometricManager = BiometricManager.from(this)
        val canAuthenticate = biometricManager.canAuthenticate(
            BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL,
        )

        if (canAuthenticate != BiometricManager.BIOMETRIC_SUCCESS && silent) {
            return
        }

        BiometricPrompt(this, executor, object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                if (!isDestroyed && generation == AppLockManager.lockGeneration) onSuccess()
            }
            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                if (!silent) onError("Unlock required: $errString")
            }
        }).authenticate(
            BiometricPrompt.PromptInfo.Builder()
                .setTitle(BuildConfig.BRAND_NAME)
                .setSubtitle(reason)
                .setAllowedAuthenticators(
                    BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL,
                )
                .build(),
        )
    }

    private fun loadPendingPushChallenge() {
        storedChallenge()?.let {
            pendingChallenge = it
            activeTab = Tab.VAULT
        }
    }

    /** Shows Android's notification question if a server may send this phone requests and it wasn't asked here yet. True: this window resumes again after the answer. */
    private fun askForNotifications(): Boolean {
        if (askedForNotifications || (store.account() == null && pendingPairings().isEmpty()) || !NotificationAccess.mayAsk(this)) return false
        // A window nobody sees asks when it comes back.
        if (!lifecycle.currentState.isAtLeast(androidx.lifecycle.Lifecycle.State.STARTED)) return false
        askedForNotifications = true
        NotificationAccess.ask(this)
        return true
    }

    /** Edge to edge, the system no longer resizes the window: the space for its bars and the keyboard is left here. */
    private fun applyRootPadding(root: View) {
        val horizontal = dp(screenEdgePaddingDp())
        root.setPadding(
            horizontal,
            dp(12) + systemBarFallbackHeight("status_bar_height"),
            horizontal,
            dp(16) + systemBarFallbackHeight("navigation_bar_height"),
        )
        ViewCompat.setOnApplyWindowInsetsListener(root) { view, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout() or WindowInsetsCompat.Type.ime())
            view.setPadding(horizontal + bars.left, dp(12) + bars.top, horizontal + bars.right, dp(16) + bars.bottom)
            insets
        }
    }

    private fun setRootContentView(root: View) {
        setContentView(root)
        val background = ThemeManager.color(this, R.color.ky_background)
        val lightBackground = androidx.core.graphics.ColorUtils.calculateLuminance(background) > 0.5
        androidx.core.view.WindowCompat.getInsetsController(window, root).apply {
            isAppearanceLightStatusBars = lightBackground
            isAppearanceLightNavigationBars = lightBackground
        }
        ViewCompat.requestApplyInsets(root)
    }

    private fun systemBarFallbackHeight(name: String): Int {
        val id = resources.getIdentifier(name, "dimen", "android")
        return if (id > 0) resources.getDimensionPixelSize(id) else 0
    }

    private fun screenEdgePaddingDp() = when {
        isExpandedWidth() -> 40
        isCompactWidth() -> 20
        else -> 28
    }

    // Nothing sits under the brand; the page title follows as its own sentence.
    private fun brand(title: String): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        gravity = Gravity.CENTER_HORIZONTAL
        setPadding(0, dp(40), 0, dp(40))
        addView(kyAuthWordmark(title, textSize = 28f, iconSizeDp = 48, centered = true))
    }

    private fun kyAuthWordmark(
        title: String = BuildConfig.BRAND_NAME,
        textSize: Float,
        iconSizeDp: Int,
        centered: Boolean = false,
    ) = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = if (centered) Gravity.CENTER else Gravity.CENTER_VERTICAL
        contentDescription = title
        addView(ImageView(context).apply {
            setImageResource(R.drawable.kypost_hero)
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
            scaleType = ImageView.ScaleType.CENTER_INSIDE
        }, LinearLayout.LayoutParams(dp(iconSizeDp), dp(iconSizeDp)).apply { marginEnd = dp(10) })
        addView(TextView(context).apply {
            text = title
            this.textSize = textSize
            typeface = context.spaceGrotesk(bold = true)
            setTextColor(ThemeManager.color(context, R.color.ky_heading))
            includeFontPadding = false
        })
    }

    private fun bottomNavigation() = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        background = GradientDrawable().apply {
            setColor(ThemeManager.color(this@MainActivity, R.color.ky_surface))
            setStroke(dp(1), ThemeManager.color(this@MainActivity, R.color.ky_border))
            cornerRadius = dp(32).toFloat()
        }
        setPadding(dp(4), dp(4), dp(4), dp(4))

        // Each item is an outline icon over a label, as KyAuth Linux does. Only the active tab
        // gets the accent-soft pill, behind its icon, with strong ink, never accent text on accent-soft.
        fun item(label: String, icon: Int, active: Boolean, onClick: () -> Unit) =
            object : LinearLayout(this@MainActivity) {
                override fun getAccessibilityClassName(): CharSequence = Button::class.java.name
            }.apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER
                isClickable = true
                isFocusable = true
                isSelected = active
                addView(ImageView(context).apply {
                    setImageResource(icon)
                    imageTintList = ColorStateList.valueOf(
                        ThemeManager.color(context, if (active) R.color.ky_heading else R.color.ky_muted),
                    )
                    scaleType = ImageView.ScaleType.CENTER
                    importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
                    if (active) {
                        background = GradientDrawable().apply {
                            setColor(ThemeManager.color(context, R.color.ky_cyan_dim))
                            cornerRadius = dp(16).toFloat()
                        }
                    }
                }, LinearLayout.LayoutParams(dp(56), dp(30)))
                addView(TextView(context).apply {
                    text = label
                    textSize = 13f
                    includeFontPadding = false
                    maxLines = 1
                    setTextColor(ThemeManager.color(context, if (active) R.color.ky_heading else R.color.ky_muted))
                    if (active) typeface = context.spaceGrotesk(bold = true)
                }, LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                ).apply { topMargin = dp(4) })
                layoutParams = LinearLayout.LayoutParams(0, dp(60), 1f)
                setOnClickListener { onClick() }
            }

        fun destination(label: String, icon: Int, tab: Tab) = item(label, icon, activeTab == tab) {
            activeTab = tab
            renderContent()
        }

        addView(destination(getString(R.string.tab_totp), R.drawable.ic_nav_vault, Tab.VAULT))
        addView(item(getString(R.string.tab_lock), R.drawable.ic_nav_padlock, active = false) {
            if (demo) {
                demoLocked = true
                pendingChallenge = null
                renderContent()
            } else {
                lockSensitiveState()
                renderContent()
            }
        }.apply { contentDescription = "Lock ${BuildConfig.BRAND_NAME}" })
        addView(destination(getString(R.string.tab_settings), R.drawable.ic_nav_settings, Tab.SETTINGS))
    }

    private fun AlertDialog.Builder.showKyDialog(): AlertDialog {
        return create().apply {
            openDialogs.add(this)
            setOnDismissListener {
                openDialogs.remove(this)
            }
            val background = GradientDrawable().apply {
                setColor(ThemeManager.color(this@MainActivity, R.color.ky_surface))
                setStroke(dp(1), ThemeManager.color(this@MainActivity, R.color.ky_border))
                cornerRadius = dp(24).toFloat()
            }
            window?.apply {
                secureWindow(this)
                setBackgroundDrawable(background)
                setDimAmount(0.45f)
            }
            setOnShowListener {
                window?.setBackgroundDrawable(background)
                findViewById<TextView>(androidx.appcompat.R.id.alertTitle)?.apply {
                    setTextColor(ThemeManager.color(this@MainActivity, R.color.ky_heading))
                    typeface = context.spaceGrotesk(bold = true)
                }
                findViewById<TextView>(android.R.id.message)?.apply {
                    setTextColor(ThemeManager.color(this@MainActivity, R.color.ky_muted))
                }
                findViewById<TextView>(androidx.appcompat.R.id.message)?.apply {
                    setTextColor(ThemeManager.color(this@MainActivity, R.color.ky_muted))
                }
                listOf(
                    DialogInterface.BUTTON_POSITIVE,
                    DialogInterface.BUTTON_NEGATIVE,
                    DialogInterface.BUTTON_NEUTRAL,
                ).forEach { which ->
                    getButton(which)?.apply {
                        setTextColor(ThemeManager.color(this@MainActivity, R.color.ky_cyan))
                        typeface = context.spaceGrotesk(bold = true)
                    }
                }
            }
            show()
            window?.let { dialogWindow ->
                val original = dialogWindow.callback
                dialogWindow.callback = object : android.view.Window.Callback by original {
                    override fun dispatchTouchEvent(event: android.view.MotionEvent): Boolean {
                        if (event.action == android.view.MotionEvent.ACTION_DOWN && !recordVaultActivity()) return true
                        return original.dispatchTouchEvent(event)
                    }
                    override fun dispatchKeyEvent(event: android.view.KeyEvent): Boolean {
                        if (event.action == android.view.KeyEvent.ACTION_DOWN && !recordVaultActivity()) return true
                        return original.dispatchKeyEvent(event)
                    }
                }
            }
        }
    }

    private fun centeredWidthParams(top: Int = 0, bottom: Int = 0, maxWidthDp: Int) = LinearLayout.LayoutParams(
        if (isCompactWidth()) LinearLayout.LayoutParams.MATCH_PARENT else dp(cappedContentWidthDp(maxWidthDp)),
        LinearLayout.LayoutParams.WRAP_CONTENT,
    ).apply {
        gravity = Gravity.CENTER_HORIZONTAL
        topMargin = dp(top)
        bottomMargin = dp(bottom)
    }

    private fun navigationParams() = centeredWidthParams(maxWidthDp = 620).apply {
        if (isExpandedWidth()) gravity = Gravity.END
    }

    private fun scrollContentParams() = FrameLayout.LayoutParams(
        if (isCompactWidth()) FrameLayout.LayoutParams.MATCH_PARENT else dp(cappedContentWidthDp(dashboardMaxWidthDp())),
        FrameLayout.LayoutParams.WRAP_CONTENT,
    ).apply {
        gravity = Gravity.CENTER_HORIZONTAL
    }

    private fun addAdaptiveCards(container: LinearLayout, cards: List<View>) {
        if (!isExpandedWidth()) {
            cards.forEach { container.addView(it) }
            return
        }

        cards.chunked(2).forEach { rowCards ->
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                layoutParams = fullWidthParams(bottom = 12)
            }
            rowCards.forEachIndexed { index, card ->
                row.addView(card, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                    marginEnd = if (index == 0) dp(6) else 0
                    marginStart = if (index == 1) dp(6) else 0
                })
            }
            if (rowCards.size == 1) {
                row.addView(Space(this), LinearLayout.LayoutParams(0, 1, 1f).apply { marginStart = dp(6) })
            }
            container.addView(row)
        }
    }

    private fun dashboardMaxWidthDp() = if (isExpandedWidth()) 960 else 560

    private fun cappedContentWidthDp(maxWidthDp: Int) = min(maxWidthDp, availableContentWidthDp())

    private fun availableContentWidthDp() = max(1, resources.configuration.screenWidthDp - (screenEdgePaddingDp() * 2))

    private fun isCompactWidth() = resources.configuration.screenWidthDp < 600

    private fun isExpandedWidth() = resources.configuration.screenWidthDp >= 840

    private fun dismissSensitiveDialogs() {
        openDialogs.toList().forEach { dialog ->
            fun clear(view: View) {
                if (view is TextView) view.text = ""
                if (view is ViewGroup) for (index in 0 until view.childCount) clear(view.getChildAt(index))
            }
            dialog.window?.decorView?.let(::clear)
            dialog.dismiss()
        }
    }

    /**
     * One prompt signs the revoke. KyIdentity refusing to drop a required factor keeps the pairing, and so
     * does a Keystore that fails: only a key that is certainly gone is unpaired without telling the server.
     * An unconfirmed re-pair is settled first: with the wrong key KyIdentity could not say that it needs
     * this phone, and both keys would go.
     */
    private fun unpairIdentity(account: PairedAccount) {
        val questions = pairingCheck().questions(account.id, account.deviceId)
        val attempts = store.pending(account.id)
        if (questions.isNotEmpty()) return checkPairing(questions) { outcome ->
            when (outcome) {
                is PairingCheck.Outcome.Confirmed -> unpairIdentity(outcome.account)
                PairingCheck.Outcome.Cancelled -> Unit
                else -> confirmUnpairUnchecked(account, attempts, outcome)
            }
        }
        // Every step that reads or deletes the device key holds the pairing guard. The steps
        // run on the UI thread, where pairings are claimed, so none can start between release and cleanup.
        if (!pairingInProgress.compareAndSet(false, true)) return toast(ACCOUNT_BUSY)
        val issuedAt = System.currentTimeMillis()
        val message = runCatching { DeviceRevokeClient.message(account.serverUrl, account.deviceId, issuedAt) }.getOrNull()
        val signature = runCatching { DeviceSigningKey.initSignature(account.keyId) }
        // A re-pair can keep the device id, so the key names this pairing.
        val key = runCatching { DeviceSigningKey.existingPublicKeyBase64(account.keyId) }
        pairingInProgress.set(false)
        val failed = signature.exceptionOrNull()?.takeUnless { it is DeviceKeyGone } ?: key.exceptionOrNull()
        if (failed != null) return toast(keyProblem(failed))
        if (message == null || signature.isFailure) return finishUnpair(DeviceRevokeClient.Outcome.FAILED, account, key.getOrNull())
        VaultUnlockPrompt.showForSignature(this, "Unpair from ${BuildConfig.IDENTITY_NAME}", signature.getOrThrow(), onAuthenticated = { authenticated ->
            if (!pairingInProgress.compareAndSet(false, true)) return@showForSignature toast(ACCOUNT_BUSY)
            // Paired again while the prompt showed: unpairing would delete that attempt's key unasked.
            if (pairingCheck().questions(account.id, account.deviceId).isNotEmpty()) {
                pairingInProgress.set(false)
                return@showForSignature toast(PAIRINGS_CHANGED)
            }
            val signed = runCatching { DeviceSigningKey.sign(message, authenticated) }.getOrElse {
                pairingInProgress.set(false)
                return@showForSignature toast(keyProblem(it))
            }
            Thread {
                val outcome = DeviceRevokeClient.revoke(account.serverUrl, account.deviceId, issuedAt, signed)
                runOnUiThread {
                    pairingInProgress.set(false)
                    presentWindow().onRevokeAnswer(outcome, account, key.getOrNull())
                }
            }.start()
        }, onFailed = { toast("Unlock required: $it") })
    }

    /** The check ended with [outcome], not with the key the server holds, so it can't be asked to remove this phone. [attempts] were pending before it. */
    private fun confirmUnpairUnchecked(account: PairedAccount, attempts: List<PendingPairing>, outcome: PairingCheck.Outcome) {
        if (account !in store.accounts() || store.pending(account.id) != attempts) return toast(PAIRINGS_CHANGED)
        if (!mayAskToUnpair()) return toast(STILL_PAIRED)
        val key = runCatching { DeviceSigningKey.existingPublicKeyBase64(account.keyId) }.getOrElse { return toast(keyProblem(it)) }
        AlertDialog.Builder(this)
            .setTitle("Unpair Device")
            .setMessage(branded(outcome.unpairQuestion()))
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Unpair") { _, _ ->
                when {
                    !mayAskToUnpair() -> toast(STILL_PAIRED)
                    pairingInProgress.get() -> toast(ACCOUNT_BUSY)
                    store.pending(account.id) != attempts -> toast(PAIRINGS_CHANGED)
                    else -> finishUnpair(DeviceRevokeClient.Outcome.FAILED, account, key)
                }
            }
            .showKyDialog()
    }

    private fun onRevokeAnswer(outcome: DeviceRevokeClient.Outcome, account: PairedAccount, key: String?) = when (outcome) {
        DeviceRevokeClient.Outcome.REVOKED, DeviceRevokeClient.Outcome.REQUIRED_FACTOR -> finishUnpair(outcome, account, key)
        DeviceRevokeClient.Outcome.CLOCK_WRONG, DeviceRevokeClient.Outcome.KEY_REFUSED, DeviceRevokeClient.Outcome.FAILED -> confirmUnpairHereOnly(outcome, account, key)
    }

    /**
     * Whether the person may be asked to remove a pairing the server still knows. An answer can come after the
     * app was locked or left, and whoever holds the phone then has not shown who they are.
     */
    private fun mayAskToUnpair() = AppLockManager.isUnlocked() && lifecycle.currentState.isAtLeast(androidx.lifecycle.Lifecycle.State.RESUMED)

    /**
     * The server didn't confirm that it removed this phone, so it may still ask for it: the pairing and its
     * [key] stay unless the person says otherwise, knowing what that can cost.
     */
    private fun confirmUnpairHereOnly(outcome: DeviceRevokeClient.Outcome, account: PairedAccount, key: String?) {
        if (isFinishing || isDestroyed || account !in store.accounts()) return
        if (!mayAskToUnpair()) return toast(STILL_PAIRED)
        val question = when (outcome) {
            DeviceRevokeClient.Outcome.CLOCK_WRONG -> R.string.unpair_clock_wrong
            DeviceRevokeClient.Outcome.KEY_REFUSED -> R.string.unpair_key_refused
            else -> R.string.unpair_unanswered
        }
        AlertDialog.Builder(this)
            .setTitle("Still paired")
            .setMessage(branded(question) + "\n\n" + branded(R.string.unpair_here_only))
            .setNegativeButton("Keep", null)
            .setPositiveButton("Remove from this phone only") { _, _ ->
                when {
                    !mayAskToUnpair() -> toast(STILL_PAIRED)
                    pairingInProgress.get() -> toast(ACCOUNT_BUSY)
                    pairingCheck().questions(account.id, account.deviceId).isNotEmpty() -> toast(PAIRINGS_CHANGED)
                    else -> finishUnpair(DeviceRevokeClient.Outcome.FAILED, account, key)
                }
            }
            .showKyDialog()
            .getButton(DialogInterface.BUTTON_NEGATIVE)?.requestFocus()
    }

    /** The end of an unpair. Any [outcome] but a required factor removes the pairing here, so with an unconfirmed one ask the person first. */
    private fun finishUnpair(outcome: DeviceRevokeClient.Outcome, account: PairedAccount, key: String?) {
        // An answer that arrives after this pairing was already removed or replaced must not delete the current key.
        if (runCatching { store.accounts().none { it.id == account.id && it.deviceId == account.deviceId && it.keyId == account.keyId } }.getOrDefault(true)) return
        // Unknown is not absent: the pairing stays, and unpairing again finishes it, also if the server has removed it.
        val stored = runCatching { DeviceSigningKey.existingPublicKeyBase64(account.keyId) }.getOrElse { return toast(keyProblem(it)) }
        if (key != stored) return
        if (outcome != DeviceRevokeClient.Outcome.REQUIRED_FACTOR) {
            // Saved first. A stop after it leaves things to delete, and no pairing without its key.
            runCatching { store.remove(account.id) }.onFailure { return toast(it.message ?: "The pairing could not be removed.") }
            DeviceSigningKey.deleteKey(account.keyId)
            // No attempt can start before this ends: pairings are claimed on this thread.
            if (!pairingInProgress.get()) finishRemovals()
            pendingChallenge = storedChallenge()
            // Other servers stay paired, or may be: only this one's instance, push state, request, key and account went.
            if (store.accounts().isEmpty() && store.pending().isEmpty()) {
                pendingReviewPairing = null
                lockSensitiveState()
            }
            renderContent()
        }
        when (outcome) {
            DeviceRevokeClient.Outcome.REVOKED -> toast("Removed from ${BuildConfig.IDENTITY_NAME}")
            DeviceRevokeClient.Outcome.REQUIRED_FACTOR -> notice("Still paired", R.string.unpair_required_factor)
            DeviceRevokeClient.Outcome.CLOCK_WRONG, DeviceRevokeClient.Outcome.KEY_REFUSED, DeviceRevokeClient.Outcome.FAILED -> notice("Unpaired on this phone", R.string.unpair_not_revoked)
        }
    }

    private fun notice(title: String, message: Int) = notice(title, branded(message))

    private fun notice(title: String, message: String) {
        if (isFinishing || isDestroyed) return
        AlertDialog.Builder(this).setTitle(title).setMessage(message).setPositiveButton("OK", null).showKyDialog()
    }

    /** The server took an answer, already cleared from storage. Reload rather than null: a newer request may have arrived meanwhile. */
    private fun onAnswerAccepted(approved: Boolean) {
        pendingChallenge = storedChallenge()
        Toast.makeText(this, if (approved) "Sign-in Approved" else "Sign-in Denied", Toast.LENGTH_SHORT).show()
        renderContent()
    }

    /** The stored request that expires first, of any pairing. One whose pairing is gone is deleted: nothing else may answer it. */
    private fun storedChallenge(): MfaChallenge? = MfaPushChallengeStore(this).let { requests ->
        (store.accounts().map { it.id } + store.pending().map { it.id }).distinct().mapNotNull { requests.load(it) }
            .filter { request -> (answering(request) != null).also { if (!it) requests.clear(request.pairingId, request.challengeId) } }
            .minByOrNull { it.expiresAtEpochMs }
    }

    /** The pairing [challenge] came to, stored or pending. Reads them afresh: a push stores what it learned before its request. */
    private fun answering(challenge: MfaChallenge): PairedAccount? = IncomingPush.answering(challenge, store.accounts(), store.pending())

    /** Whether [challenge] is still stored and [account], with this key, is still the pairing it came to. */
    private fun mayAnswer(challenge: MfaChallenge, account: PairedAccount): Boolean =
        MfaPushChallengeStore(this).load(account.id)?.challengeId == challenge.challengeId &&
            answering(challenge)?.sameDevice(account) == true

    /** `host[:port]` of [account]'s server, as the request card shows it. */
    private fun serverName(account: PairedAccount) = serverName(account.serverUrl)

    /** Locks KyAuth; [AppLockManager.onLock] then clears every window, this one included. */
    private fun lockSensitiveState() = AppLockManager.lock()

    private fun clearSensitiveState() {
        isVaultLoading = false
        vaultLoadGeneration = null
        vaultLoaded = false
        pendingTotpEntry = null
        dismissSensitiveDialogs()
        totpEntries.clear()
        totpViews.clear()
        // The clipboard is left to copySensitiveText's timer: leaving the app to paste a code locks it.
    }

    private fun copyTotpCode(clipboard: ClipboardManager, code: String, remainingSeconds: Long) {
        copySensitiveText(code, remainingSeconds, clipboard)
    }

    private fun copySensitiveText(value: String, clearAfterSeconds: Long, clipboard: ClipboardManager? = null) {
        val targetClipboard = clipboard ?: getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val label = "KyAuth:${UUID.randomUUID()}"
        val clip = ClipData.newPlainText(label, value).apply {
            description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        copiedSensitiveLabel = label
        expiredClipLabel = null
        targetClipboard.setPrimaryClip(clip)
        handler.postDelayed({
            if (copiedSensitiveLabel == label) {
                expiredClipLabel = label
                clearExpiredClip()
            }
        }, clearAfterSeconds * 1_000)
    }

    /**
     * Clears the expired code only if it is still the clip, so something copied later stays. Android
     * hides the clipboard from an unfocused app (the description reads null): then KyAuth waits for
     * its next window focus.
     */
    private fun clearExpiredClip() {
        val label = expiredClipLabel ?: return
        val clipboard = getSystemService(ClipboardManager::class.java)
        val current = clipboard.primaryClipDescription ?: return
        if (current.label == label) clipboard.clearPrimaryClip()
        expiredClipLabel = null
        if (copiedSensitiveLabel == label) copiedSensitiveLabel = null
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) clearExpiredClip()
    }
}
