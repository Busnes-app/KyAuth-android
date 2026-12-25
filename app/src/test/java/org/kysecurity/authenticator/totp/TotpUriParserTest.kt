package org.kysecurity.authenticator.totp

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Test

class TotpUriParserTest {
    @Test
    fun parsesStandardOtpAuthUri() {
        val uri = "otpauth://totp/KySecurity:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=KySecurity&algorithm=SHA256&digits=8&period=60"
        val entry = TotpUriParser.parse(uri)

        assertEquals("KySecurity (alice@example.com)", entry.title)
        assertEquals("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", entry.secretBase32)
        assertEquals("KySecurity", entry.issuer)
        assertEquals(8, entry.digits)
        assertEquals(60L, entry.periodSeconds)
        assertEquals(TotpEntry.Algorithm.SHA256, entry.algorithm)
    }

    @Test
    fun parsesMinimalOtpAuthUri() {
        val uri = "otpauth://totp/GitHub:user?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY"
        val entry = TotpUriParser.parse(uri)

        assertEquals("GitHub (user)", entry.title)
        assertEquals("GEZDGNBVGY3TQOJQGEZDGNBVGY", entry.secretBase32)
        assertEquals(6, entry.digits)
        assertEquals(30L, entry.periodSeconds)
        assertEquals(TotpEntry.Algorithm.SHA1, entry.algorithm)
    }

    @Test
    fun rejectsInvalidSchemeOrHost() {
        assertThrows(IllegalArgumentException::class.java) {
            TotpUriParser.parse("https://example.com")
        }
        assertThrows(IllegalArgumentException::class.java) {
            TotpUriParser.parse("otpauth://hotp/account?secret=ABC")
        }
    }

    @Test
    fun rejectsSecretThatDecodesToNothing() {
        // A single Base32 character carries five bits and decodes to an empty HMAC key. Accepting
        // it used to persist an entry that crashed the TOTP list on every launch.
        assertThrows(IllegalArgumentException::class.java) {
            TotpUriParser.parse("otpauth://totp/Acme?secret=A")
        }
        assertThrows(IllegalArgumentException::class.java) {
            TotpUriParser.parse("otpauth://totp/Acme?secret=%3D")
        }
    }

    @Test
    fun rejectsImportsBelow80Bits() {
        for (secret in listOf("AA", "JBSWY3DPEHPK3PX")) {
            assertThrows(IllegalArgumentException::class.java) {
                TotpUriParser.parse("otpauth://totp/Acme?secret=$secret")
            }
        }
    }

    @Test
    fun acceptsAnIssuers80BitKey() {
        assertEquals("JBSWY3DPEHPK3PXP", TotpUriParser.parse("otpauth://totp/Acme?secret=JBSWY3DPEHPK3PXP").secretBase32)
    }

    private fun link(label: String = "Acme:me", more: String = "") =
        TotpUriParser.parse("otpauth://totp/$label?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ$more")

    @Test
    fun decodesTheLabelOnce() {
        assertEquals("Acme (me+tag@example.com)", link("Acme:me+tag@example.com").title)
        assertEquals("Acme (me+tag@example.com)", link("Acme%3Ame%2Btag%40example.com").title)
        assertEquals("Acme Ltd (me)", link("Acme%20Ltd:me").title)
        assertEquals("Acme (100%)", link("Acme:100%25").title) // a second decoding would fail here
        assertEquals("Acme (a%2Bb)", link("Acme:a%252Bb").title)
    }

    @Test
    fun refusesWhatItCannotCompute() {
        for (more in listOf(
            "&algorithm=MD5", "&algorithm=", "&algorithm=SHA3-256",
            "&digits=six", "&digits=", "&digits=5", "&digits=10", "&digits=99999999999",
            "&period=half", "&period=", "&period=0", "&period=-30", "&period=99999999999",
        )) assertThrows(more, UnsupportedTotpException::class.java) { link(more = more) }
    }

    @Test
    fun acceptsTheSpellingsOfKnownAlgorithms() {
        for ((name, algorithm) in mapOf(
            "sha1" to TotpEntry.Algorithm.SHA1, "HmacSHA1" to TotpEntry.Algorithm.SHA1,
            "SHA-256" to TotpEntry.Algorithm.SHA256, "HMAC-SHA-512" to TotpEntry.Algorithm.SHA512,
        )) assertEquals(name, algorithm, link(more = "&algorithm=$name").algorithm)
        assertEquals(60L, link(more = "&digits=6&period=60").periodSeconds)
    }
}
