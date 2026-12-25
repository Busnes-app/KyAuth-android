package org.kysecurity.authenticator.totp

import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.util.Locale

/** A link that asks for codes this app can't make. Guessing instead would show codes that never work. */
class UnsupportedTotpException(what: String) : IllegalArgumentException("Unsupported OTP $what")

object TotpUriParser {
    fun parse(uriString: String): TotpEntry {
        val raw = uriString.trim()
        require(raw.isNotBlank()) { "URI is empty" }
        val uri = URI(raw)
        require(uri.scheme.equals("otpauth", ignoreCase = true)) {
            "Invalid OTP URI scheme: ${uri.scheme}"
        }
        require(uri.host.equals("totp", ignoreCase = true)) {
            "Only TOTP is currently supported (got ${uri.host})"
        }

        // Label: path after host. URI has decoded it; decoding again would change names with '+' or '%'.
        val label = uri.path.orEmpty().trimStart('/').ifBlank { "Account" }

        val queryParams = uri.rawQuery.orEmpty().split('&').mapNotNull { part ->
            val idx = part.indexOf('=')
            if (idx < 0) null else decode(part.substring(0, idx)) to decode(part.substring(idx + 1))
        }.toMap()

        val secret = queryParams["secret"].orEmpty().trim()
        require(secret.isNotBlank()) { "Missing OTP secret parameter" }
        TotpGenerator.requireStrongSecret(secret)

        val issuer = queryParams["issuer"]?.trim()?.ifBlank { null }
        // Absent means the usual value; present but unusable is refused.
        val digits = number(queryParams, "digits", default = 6, allowed = 6..8)
        val period = number(queryParams, "period", default = 30, allowed = 1..MAX_PERIOD_SECONDS)
        // Some issuers write "HmacSHA256" or "SHA-256".
        val algorithm = when (queryParams["algorithm"]?.trim()?.uppercase(Locale.ROOT)?.removePrefix("HMAC")?.replace("-", "")) {
            null, "SHA1" -> TotpEntry.Algorithm.SHA1
            "SHA256" -> TotpEntry.Algorithm.SHA256
            "SHA512" -> TotpEntry.Algorithm.SHA512
            else -> throw UnsupportedTotpException("algorithm")
        }

        val title = when {
            label.contains(':') -> {
                val prefix = label.substringBefore(':').trim()
                val suffix = label.substringAfter(':').trim()
                if (suffix.isNotBlank()) "$prefix ($suffix)" else prefix
            }
            !issuer.isNullOrBlank() && !label.equals(issuer, ignoreCase = true) -> "$issuer ($label)"
            else -> label
        }

        return TotpEntry(
            title = title,
            secretBase32 = secret,
            digits = digits,
            periodSeconds = period.toLong(),
            algorithm = algorithm,
            issuer = issuer,
        )
    }

    private fun number(params: Map<String, String>, name: String, default: Int, allowed: IntRange): Int {
        val value = params[name] ?: return default
        return value.trim().toIntOrNull()?.takeIf { it in allowed } ?: throw UnsupportedTotpException(name)
    }

    private const val MAX_PERIOD_SECONDS = 24 * 60 * 60

    private fun decode(value: String): String = URLDecoder.decode(value, StandardCharsets.UTF_8.name())
}
