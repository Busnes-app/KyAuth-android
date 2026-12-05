package org.kysecurity.authenticator.pairing

import java.net.URI
import java.net.URLEncoder
import org.kysecurity.authenticator.BuildConfig

object PairingEndpoint {
    fun validateServerUrl(serverUrl: String): String {
        val server = URI(serverUrl.trim())
        require(server.host != null && server.userInfo == null && server.query == null && server.fragment == null) {
            "Enter a complete server URL without credentials or a path query"
        }
        require(server.scheme == "https" || (BuildConfig.DEBUG && server.scheme == "http" && isLoopback(server.host))) {
            "Server must use HTTPS except for loopback development"
        }
        return serverUrl.trim().trimEnd('/')
    }

    fun registrationUrl(serverUrl: String): URI = endpoint(serverUrl, "/api/notifications/native/register")

    fun tokenUrl(serverUrl: String): URI = endpoint(serverUrl, "/oauth/token")

    /** `.../api/notifications/native/devices/{deviceId}/{action}`, the device-signed routes. */
    fun deviceUrl(serverUrl: String, deviceId: String, action: String): URI {
        val register = registrationUrl(serverUrl)
        val base = register.path.removeSuffix("/api/notifications/native/register")
        val id = URLEncoder.encode(deviceId, "UTF-8").replace("+", "%20")
        return URI("${register.scheme}://${register.rawAuthority}$base/api/notifications/native/devices/$id/$action")
    }

    private fun endpoint(serverUrl: String, path: String): URI {
        val server = URI(validateServerUrl(serverUrl))
        val basePath = server.path.orEmpty().trimEnd('/')
        return URI(server.scheme, null, server.host, server.port, basePath + path, null, null)
    }

    fun validatedRegistrationUrl(serverUrl: String, candidate: String?): URI {
        val fallback = registrationUrl(serverUrl)
        if (candidate.isNullOrBlank()) return fallback
        val registration = URI(candidate.trim())
        require(registration.scheme == "https" || (BuildConfig.DEBUG && registration.scheme == "http" && isLoopback(registration.host.orEmpty()))) {
            "Registration URL must use HTTPS"
        }
        require(registration.host != null && registration.userInfo == null && registration.query == null && registration.fragment == null) {
            "Invalid registration URL"
        }
        require(sameOrigin(registration, URI(serverUrl.trim()))) {
            "Registration URL must be on the same server as the QR code"
        }
        return registration
    }

    /** Requires [candidate] to be a bare HTTPS URL with the exact same origin as [expectedOrigin]. */
    internal fun requireExactOrigin(candidate: String, expectedOrigin: String, label: String = "Server URL"): String {
        val expected = URI(expectedOrigin.trim())
        require(
            expected.scheme.equals("https", ignoreCase = true) &&
                expected.host != null &&
                expected.userInfo == null &&
                expected.query == null &&
                expected.fragment == null,
        ) {
            "Invalid expected origin"
        }
        val actual = URI(candidate.trim())
        require(
            actual.scheme.equals("https", ignoreCase = true) &&
                actual.host != null &&
                actual.userInfo == null &&
                actual.query == null &&
                actual.fragment == null,
        ) {
            "$label must use HTTPS without credentials or query parameters"
        }
        val path = actual.path.orEmpty()
        require(path.isEmpty() || path == "/") {
            "$label must not include a path"
        }
        require(sameOrigin(actual, expected)) {
            "$label must match $expectedOrigin"
        }
        return candidate.trim().trimEnd('/')
    }

    internal fun sameOrigin(a: URI, b: URI): Boolean =
        a.scheme.equals(b.scheme, ignoreCase = true) &&
            a.host.equals(b.host, ignoreCase = true) &&
            effectivePort(a) == effectivePort(b)

    private fun effectivePort(uri: URI): Int =
        if (uri.port != -1) uri.port else if (uri.scheme.equals("https", ignoreCase = true)) 443 else 80

    private fun isLoopback(host: String): Boolean =
        host.equals("localhost", ignoreCase = true) || host == "127.0.0.1" || host == "::1" || host == "10.0.2.2"
}
