package org.kysecurity.authenticator.signon

import android.content.Context
import android.content.pm.PackageManager
import org.kysecurity.authenticator.BuildConfig
import java.security.MessageDigest

data class TrustedCaller(val packageName: String, val label: String)

/**
 * The apps allowed to ask for a KyIdentity sign-on token, by package and signing certificate.
 *
 * Package name alone proves nothing: anyone can build an APK named `org.kysecurity.mail`. The
 * SHA-256 of the signing certificate is what Android will not let an impostor forge. Every
 * package sharing the caller's UID must be pinned, because a shared UID reads the same
 * process memory.
 */
object TrustedConsumers {
    // SHA-256 of the DER signing certificate, lowercase hex.
    // Play re-signs org.kysecurity.mail with Play App Signing (classical + post-quantum keys);
    // GitHub and F-Droid builds are signed with the KyPost release key.
    private const val MAIL_RELEASE_CERT =
        "6f78411156058c1d27d5160699b73c0f45de266282383d8ca4361592e03a6c8e"
    private val MAIL_PLAY_CERTS: Set<String> = setOf(
        "d90ac235d8662ea71c1350198b7cf0e772b077ce51c9afc445800acaf44e60f4",
        "0ee61a1f02417bbea7fb93ec5e3c9224bbbeb0010b1d036ca0ed0223bf0a3f4b",
        "9cec4bd37ee58944aed26ac059c1150add48c657c55fb7c2ffb73795755f26b5",
        MAIL_RELEASE_CERT,
    )
    private val MAIL_RELEASE_ONLY: Set<String> = setOf(MAIL_RELEASE_CERT)

    private class Consumer(val label: String, val digests: Set<String>)

    private val CONSUMERS: Map<String, Consumer> = mapOf(
        "org.kysecurity.mail" to Consumer(BuildConfig.MAIL_NAME, MAIL_PLAY_CERTS),
        "org.kysecurity.mail.fdroid" to Consumer(BuildConfig.MAIL_NAME, MAIL_RELEASE_ONLY),
        "org.kysecurity.mail.krotri.fdroid" to Consumer(BuildConfig.MAIL_NAME, MAIL_RELEASE_ONLY),
        "org.kysecurity.mail.github" to Consumer(BuildConfig.MAIL_NAME, MAIL_RELEASE_ONLY),
        "org.kysecurity.mail.ky.github" to Consumer(BuildConfig.MAIL_NAME, MAIL_RELEASE_ONLY),
    )
    internal val PINS: Map<String, Set<String>> = CONSUMERS.mapValues { it.value.digests }

    fun isTrusted(context: Context, callerUid: Int): TrustedCaller? {
        val pm = context.packageManager
        val packages = pm.getPackagesForUid(callerUid)?.toList().orEmpty()
        val debugDigest = BuildConfig.DEBUG_CONSUMER_CERT.takeIf { BuildConfig.DEBUG && it.isNotBlank() }
        return decide(packages, { pkg -> signingDigests(pm, pkg) }, debugDigest)
    }

    /** True only when [packageName] is installed and every package in its UID passes [decide]. */
    fun isTrustedPackage(context: Context, packageName: String): Boolean {
        val pm = context.packageManager
        val uid = runCatching { pm.getApplicationInfo(packageName, 0).uid }.getOrNull() ?: return false
        val packages = pm.getPackagesForUid(uid)?.toList().orEmpty()
        if (packageName !in packages) return false
        val debugDigest = BuildConfig.DEBUG_CONSUMER_CERT.takeIf { BuildConfig.DEBUG && it.isNotBlank() }
        return decide(packages, { pkg -> signingDigests(pm, pkg) }, debugDigest) != null
    }

    internal fun decide(
        packagesForUid: List<String>,
        certDigestsFor: (String) -> Set<String>,
        extraDebugDigest: String?,
    ): TrustedCaller? {
        if (packagesForUid.isEmpty()) return null
        for (pkg in packagesForUid) {
            val pinned = CONSUMERS[pkg]?.digests ?: return null
            val allowed = if (extraDebugDigest != null) pinned + extraDebugDigest else pinned
            val actual = certDigestsFor(pkg)
            if (actual.isEmpty() || !allowed.containsAll(actual)) return null
        }
        val first = packagesForUid.first()
        return TrustedCaller(first, CONSUMERS.getValue(first).label)
    }

    private fun signingDigests(pm: PackageManager, pkg: String): Set<String> = runCatching {
        val info = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
        val signing = info.signingInfo ?: return emptySet()
        if (signing.hasMultipleSigners()) return emptySet()
        signing.signingCertificateHistory.map { sig ->
            MessageDigest.getInstance("SHA-256").digest(sig.toByteArray()).joinToString("") { "%02x".format(it) }
        }.toSet()
    }.getOrDefault(emptySet())
}
