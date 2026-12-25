package org.kysecurity.authenticator.security

import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import java.util.Base64
import javax.crypto.Cipher
import org.json.JSONObject
import org.kysecurity.authenticator.BuildConfig

/** The VaultKek-wrapped plaintext: `{"totp": base64}`. Unknown fields from older builds are ignored. */
internal fun serializeWrappedKeys(totpKey: ByteArray): ByteArray =
    JSONObject().put("totp", Base64.getEncoder().encodeToString(totpKey)).toString().toByteArray(Charsets.UTF_8)

internal fun parseWrappedKeys(plain: ByteArray): ByteArray =
    Base64.getDecoder().decode(JSONObject(String(plain, Charsets.UTF_8)).getString("totp"))

/**
 * Owns the lock state and the TOTP vault key, wrapped by [VaultKek], an authentication-bound
 * Keystore key: unwrapping requires a cipher the framework has already authenticated.
 */
object AppLockManager {
    private const val PREFS_NAME = "app_lock"
    private const val KEY_PIN_HASH = "pin_hash"
    private const val KEY_PIN_SALT = "pin_salt"
    private const val KEY_KEK_WRAPPED_KEYS = "kek_wrapped_keys"
    private const val KEY_VAULT_SALT = "vault_salt"
    private const val KEY_WRAPPED_VAULT_KEY = "wrapped_vault_key"
    private const val KEY_PIN_ENABLED = "pin_enabled"

    /** Which [PinPeppers] the stored PIN was set up with; absent in builds that had only the first pair. */
    private const val KEY_PIN_PEPPERS = "pin_peppers"
    private const val KEY_FAILED_ATTEMPTS = "failed_attempts"
    private const val KEY_FAILED_AT_BOOT = "failed_at_boot"
    private const val KEY_FAILED_AT_ELAPSED_SEC = "failed_at_elapsed_sec"

    /** Earlier builds measured the waiting time with the date and time. */
    private const val RETIRED_RETRY_AFTER_EPOCH_SEC = "retry_after_epoch_sec"

    private const val LEGACY_BIOMETRIC_WRAPPED_VAULT_KEY = "biometric_wrapped_vault_key"

    // Retired with the password vault; removed so no wrapped key outlives it.
    private const val RETIRED_HAS_PASSWORD_VAULT_KEY = "has_password_vault_key"
    private const val RETIRED_PASSWORD_VAULT_SALT = "password_vault_salt"
    private const val RETIRED_WRAPPED_PASSWORD_VAULT_KEY = "wrapped_password_vault_key"
    private const val RETIRED_BIOMETRIC_WRAPPED_PASSWORD_VAULT_KEY = "biometric_wrapped_password_vault_key"

    @Volatile
    private var activeVaultKey: ByteArray? = null

    @Volatile
    private var isUnlocked: Boolean = false

    @Volatile
    var lockGeneration: Long = 0L
        private set

    val idleLock = IdleLock()

    /** Called after every lock, on the locking thread: every open window must drop what it shows. */
    @Volatile
    var onLock: (() -> Unit)? = null

    fun isUnlocked(): Boolean = isUnlocked

    fun getVaultKey(): ByteArray? = if (isUnlocked) activeVaultKey else null

    @Synchronized
    fun lock() {
        lockGeneration++
        idleLock.reset()
        isUnlocked = false
        activeVaultKey?.fill(0)
        activeVaultKey = null
        onLock?.invoke()
    }

    fun onWipe() {
        lock()
        VaultKek.delete()
    }

    private fun getPrefs(context: Context): SharedPreferences =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun isPinEnabled(context: Context): Boolean =
        getPrefs(context).getBoolean(KEY_PIN_ENABLED, false)

    fun hasPinSet(context: Context): Boolean =
        getPrefs(context).getString(KEY_PIN_HASH, null) != null

    private fun pinPeppers(context: Context): PinPeppers =
        getPrefs(context).getString(KEY_PIN_PEPPERS, null)?.let(PinPeppers::valueOf) ?: PinPeppers.UNLOCKED_ONLY

    /**
     * Whether Android would delete the keys behind the PIN together with the screen lock. Only the PIN
     * itself can move them: the next unlock with it does, or setting it again.
     */
    fun pinNeedsRenewal(context: Context, sdk: Int = Build.VERSION.SDK_INT): Boolean =
        hasPinSet(context) && pinPeppers(context) != PinPeppers.LASTING && PinPeppers.forSdk(sdk) == PinPeppers.LASTING

    /** The wrong PINs so far, with [PinFailurePolicy.current] applied and stored. */
    @Synchronized
    fun getFailureState(context: Context, now: BootTime = BootTime.now(context)): PinFailureState {
        val prefs = getPrefs(context)
        val stored = PinFailureState(
            failedAttempts = prefs.getInt(KEY_FAILED_ATTEMPTS, 0),
            lastFailure = if (!prefs.contains(KEY_FAILED_AT_BOOT)) null
                else BootTime(prefs.getInt(KEY_FAILED_AT_BOOT, 0), prefs.getLong(KEY_FAILED_AT_ELAPSED_SEC, 0)),
        )
        return PinFailurePolicy.current(stored, now).also { if (it != stored) saveFailureState(context, it) }
    }

    /** Written synchronously: an attempt must be durably counted before the caller learns the result. */
    private fun saveFailureState(context: Context, state: PinFailureState) {
        getPrefs(context).edit()
            .putInt(KEY_FAILED_ATTEMPTS, state.failedAttempts)
            .remove(RETIRED_RETRY_AFTER_EPOCH_SEC)
            .apply {
                if (state.lastFailure == null) remove(KEY_FAILED_AT_BOOT).remove(KEY_FAILED_AT_ELAPSED_SEC)
                else putInt(KEY_FAILED_AT_BOOT, state.lastFailure.bootCount).putLong(KEY_FAILED_AT_ELAPSED_SEC, state.lastFailure.elapsedSeconds)
            }
            .commit()
    }

    fun clearFailureState(context: Context) {
        saveFailureState(context, PinFailureState())
    }

    /**
     * Sets or changes the local PIN. Derives keys, wraps the vault key, and stores salt/hash.
     */
    @Synchronized
    fun setupPin(context: Context, pin: String, sdk: Int = Build.VERSION.SDK_INT) {
        val validation = PinPolicy.validate(pin)
        require(validation is PinPolicy.ValidationResult.Valid) {
            (validation as PinPolicy.ValidationResult.Error).message
        }
        check(isUnlocked) { "Unlock ${BuildConfig.BRAND_NAME} before setting a PIN" }

        val peppers = PinPeppers.forSdk(sdk)
        peppers.credential.ensureExists()
        peppers.pin.ensureExists()

        val pinSalt = CredentialCipher.generateRandomSalt()
        val vaultSalt = CredentialCipher.generateRandomSalt()
        val pinHash = CredentialCipher.hashPinForStorage(pin, pinSalt, peppers.pin)

        val vaultKey = checkNotNull(activeVaultKey) { "No vault key to protect with a PIN" }
        val wrapped = CredentialCipher.wrap(vaultKey, CredentialCipher.deriveKey(pin, vaultSalt, peppers.credential))

        val prefs = getPrefs(context)
        val previous = listOf(KEY_PIN_HASH, KEY_PIN_SALT, KEY_VAULT_SALT, KEY_WRAPPED_VAULT_KEY, KEY_PIN_PEPPERS).associateWith { prefs.getString(it, null) }
        val wasEnabled = prefs.getBoolean(KEY_PIN_ENABLED, false)
        val editor = prefs.edit()
            .putString(KEY_PIN_HASH, pinHash)
            .putString(KEY_PIN_SALT, Base64.getEncoder().encodeToString(pinSalt))
            .putString(KEY_VAULT_SALT, Base64.getEncoder().encodeToString(vaultSalt))
            .putString(KEY_WRAPPED_VAULT_KEY, wrapped.serialize())
            .putString(KEY_PIN_PEPPERS, peppers.name)
            .putBoolean(KEY_PIN_ENABLED, true)

        if (!editor.commit()) {
            // A failed commit still changed the in-memory prefs; the next write would persist a PIN the user was told was not saved.
            prefs.edit().apply { previous.forEach { (key, value) -> putString(key, value) } }.putBoolean(KEY_PIN_ENABLED, wasEnabled).commit()
            error("storage error")
        }
        clearFailureState(context)
        // Only now does nothing stored need the other pair; a v0.1 vault key not yet moved still needs its credential key.
        for (unused in PinPeppers.entries - peppers) {
            unused.pin.delete()
            if (!hasLegacyWrapping(context)) unused.credential.delete()
        }
    }

    /** Lets the stored PIN unlock again. One that [pinNeedsRenewal] must be set again instead. */
    fun enablePin(context: Context, sdk: Int = Build.VERSION.SDK_INT) {
        check(hasPinSet(context) && !pinNeedsRenewal(context, sdk)) { "Set the PIN again" }
        savePinEnabled(context, true)
    }

    /**
     * Stops the PIN from unlocking. After the screen lock was removed the PIN may be all that still opens
     * the vault, so the vault key is first wrapped again for the fingerprint or screen lock, under a key that
     * works. Throws, with the PIN still on, when that is not possible.
     */
    @Synchronized
    fun disablePin(context: Context) {
        val key = checkNotNull(getVaultKey()) { "Unlock ${BuildConfig.BRAND_NAME} first." }
        check(persistWrappedKeys(context, key)) { "This phone could not save the change." }
        savePinEnabled(context, false)
    }

    private fun savePinEnabled(context: Context, enabled: Boolean) {
        val prefs = getPrefs(context)
        if (prefs.edit().putBoolean(KEY_PIN_ENABLED, enabled).commit()) return
        // A failed commit still changed the prefs in memory.
        prefs.edit().putBoolean(KEY_PIN_ENABLED, !enabled).commit()
        error("This phone could not save the change.")
    }

    /**
     * Returns the cipher that must be handed to `BiometricPrompt.CryptoObject`, creating the
     * wrapping key on first use. Throws [VaultKek.NoSecureLockScreen] on a device that cannot bind
     * a key to user authentication — surfaced here, before the prompt, so the user is told why.
     */
    fun unlockCipher(): Cipher = VaultKek.unwrapCipher()

    /**
     * Unlocks with Biometric / Device Credential. [authenticatedCipher] must come from a
     * `BiometricPrompt.AuthenticationResult`; it may only be null on a device with no wrapped keys.
     * A fresh key is made only when no vault exists: one it could never open would lock the user out.
     */
    @Synchronized
    fun unlockWithBiometrics(context: Context, authenticatedCipher: Cipher?, vaultExists: Boolean): Boolean {
        val stored = when {
            getPrefs(context).getString(KEY_KEK_WRAPPED_KEYS, null) != null -> {
                val cipher = authenticatedCipher ?: return false
                unwrapKeys(context, cipher) ?: return false
            }
            hasLegacyWrapping(context) -> migrateLegacyWrapping(context) ?: return false
            vaultExists -> return false
            else -> null
        }
        val key = stored ?: CredentialCipher.generateVaultKey()
        // A new key's only copy is the wrapped one: no vault may be written under a key that was not saved.
        if (!persistWrappedKeys(context, key) && stored == null) {
            key.fill(0)
            getPrefs(context).edit().remove(KEY_KEK_WRAPPED_KEYS).commit()
            return false
        }
        adopt(key)
        clearFailureState(context)
        return true
    }

    /**
     * Verifies PIN and unlocks the vault. Enforces escalating delay and self-wipe after 5 failed
     * attempts. Synchronized so that concurrent attempts cannot share one failure count.
     */
    @Synchronized
    fun unlockWithPin(
        context: Context,
        pin: String,
        now: BootTime = BootTime.now(context),
        sdk: Int = Build.VERSION.SDK_INT,
    ): Boolean {
        val state = getFailureState(context, now)
        if (!PinFailurePolicy.mayTry(state, now)) {
            return false
        }

        val prefs = getPrefs(context)
        val storedHash = prefs.getString(KEY_PIN_HASH, null) ?: return false
        val pinSaltB64 = prefs.getString(KEY_PIN_SALT, null) ?: return false
        val vaultSaltB64 = prefs.getString(KEY_VAULT_SALT, null) ?: return false
        val wrappedB64 = prefs.getString(KEY_WRAPPED_VAULT_KEY, null) ?: return false

        val peppers = pinPeppers(context)
        val pinSalt = Base64.getDecoder().decode(pinSaltB64)
        val candidateHash = CredentialCipher.hashPinForStorage(pin, pinSalt, peppers.pin)

        if (candidateHash != storedHash) {
            val newState = PinFailurePolicy.registerFailure(state, now)
            saveFailureState(context, newState)

            if (PinFailurePolicy.mustWipe(newState)) {
                SecurityWipe.wipe(context)
            }
            return false
        }

        val vaultKey = runCatching {
            val wrapped = WrappedSecret.deserialize(wrappedB64) ?: return false
            CredentialCipher.unwrap(wrapped, CredentialCipher.deriveKey(pin, Base64.getDecoder().decode(vaultSaltB64), peppers.credential))
        }.getOrElse { if (it is PepperGone) throw it else return false }

        clearFailureState(context)
        // The copy for the fingerprint or screen lock. Without a screen lock it can't be made, and the PIN must still open the vault.
        runCatching { persistWrappedKeys(context, vaultKey) }
        adopt(vaultKey)
        if (pinNeedsRenewal(context, sdk)) runCatching { setupPin(context, pin, sdk) }
        return true
    }

    private fun adopt(key: ByteArray) {
        activeVaultKey?.fill(0)
        activeVaultKey = key
        isUnlocked = true
    }

    private fun unwrapKeys(context: Context, authenticatedCipher: Cipher): ByteArray? {
        val blob = getPrefs(context).getString(KEY_KEK_WRAPPED_KEYS, null) ?: return null
        return runCatching {
            val plain = VaultKek.unwrap(authenticatedCipher, Base64.getDecoder().decode(blob))
            try { parseWrappedKeys(plain) } finally { plain.fill(0) }
        }.getOrNull()
    }

    /** Returns whether the wrapped key reached storage. */
    private fun persistWrappedKeys(context: Context, totpKey: ByteArray): Boolean {
        val wrapped = VaultKek.wrap(serializeWrappedKeys(totpKey))
        return getPrefs(context).edit()
            .putString(KEY_KEK_WRAPPED_KEYS, Base64.getEncoder().encodeToString(wrapped))
            .remove(LEGACY_BIOMETRIC_WRAPPED_VAULT_KEY)
            .remove(RETIRED_HAS_PASSWORD_VAULT_KEY)
            .remove(RETIRED_PASSWORD_VAULT_SALT)
            .remove(RETIRED_WRAPPED_PASSWORD_VAULT_KEY)
            .remove(RETIRED_BIOMETRIC_WRAPPED_PASSWORD_VAULT_KEY)
            .commit()
    }

    private fun hasLegacyWrapping(context: Context): Boolean =
        getPrefs(context).getString(LEGACY_BIOMETRIC_WRAPPED_VAULT_KEY, null) != null

    /**
     * One-shot upgrade from the pre-[VaultKek] wrapping, which any in-process code could undo.
     * Only reachable after a successful authentication. Delete once no v0.1 installs remain.
     */
    private fun migrateLegacyWrapping(context: Context): ByteArray? {
        val prefs = getPrefs(context)
        return runCatching {
            val blob = prefs.getString(LEGACY_BIOMETRIC_WRAPPED_VAULT_KEY, null) ?: return null
            val salt = Base64.getDecoder().decode(prefs.getString(KEY_VAULT_SALT, null) ?: return null)
            val wrapped = WrappedSecret.deserialize(blob) ?: return null
            CredentialCipher.unwrap(wrapped, CredentialCipher.deriveLegacyWrapKey(salt))
        }.getOrNull()
    }
}
