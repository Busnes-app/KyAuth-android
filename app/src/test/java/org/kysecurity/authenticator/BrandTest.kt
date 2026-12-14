package org.kysecurity.authenticator

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.authenticator.signon.TrustedConsumers
import java.io.File

/** Brand and channel are orthogonal: krotri ships Krotri Auth (play, github, fdroid); ky ships KyAuth (github, fdroid). */
class BrandTest {
    private val isKrotri = BuildConfig.FLAVOR_brand == "krotri"
    private val isPlay = BuildConfig.FLAVOR_channel == "play"
    private val profileFile = if (isKrotri) "brand-build-krotri.json" else "brand-build.json"
    private val brandJson get() = JSONObject(File(profileFile).readText())
    private fun native(product: String) =
        brandJson.getJSONObject("products").getJSONObject(product).getJSONObject("native")

    @Test
    fun buildConfigMatchesBrandAndChannel() {
        assertTrue(
            "unexpected flavor ${BuildConfig.FLAVOR}",
            BuildConfig.FLAVOR in setOf("krotriPlay", "krotriGithub", "krotriFdroid", "kyGithub", "kyFdroid"),
        )
        assertEquals("org.kysecurity.authenticator", BuildConfig.APPLICATION_ID)
        assertEquals(isPlay, BuildConfig.HAS_FCM)
        val expectedProfile = if (isKrotri) "krotri" else "ky"
        assertEquals(expectedProfile, BuildConfig.BRAND_PROFILE)
        assertEquals(native("kyauth").getString("name"), BuildConfig.BRAND_NAME)
        assertEquals(native("kyidentity").getString("name"), BuildConfig.IDENTITY_NAME)
        assertEquals(native("kypost").getString("name"), BuildConfig.MAIL_NAME)
        assertEquals(brandJson.getJSONObject("strings").getString("operatorLine"), BuildConfig.OPERATOR_LINE)
        val expectedTheme = if (isKrotri) "heather-pair" else "busnes-pair"
        assertEquals(expectedTheme, BuildConfig.DEFAULT_THEME_PAIR)
    }

    @Test
    fun kyNeverShowsKrotriAndKrotriNeverShowsKyProductNames() {
        val kyProductNames = Regex("""\b(KyAuth|KyIdentity|KySignOn|KyPost|KyDrive|KyCalendar|KyNotes|KyMessages|KyVault|KyVerify)\b""")
        val krotri = Regex("""\bKrotri\b""", RegexOption.IGNORE_CASE)
        val zentri = Regex("""\bZentri\b""", RegexOption.IGNORE_CASE)
        val mailPin = TrustedConsumers.PINS.getValue("org.kysecurity.mail").first()
        val consumerLabel = TrustedConsumers.decide(listOf("org.kysecurity.mail"), { setOf(mailPin) }, null)!!.label
        val launcherLabel = native("kyauth").getString("launcherLabel")
        val themeNames = Themes.pairs.map { it.name }

        val displayValues = listOf(
            BuildConfig.BRAND_NAME,
            BuildConfig.IDENTITY_NAME,
            BuildConfig.MAIL_NAME,
            BuildConfig.OPERATOR_LINE,
            consumerLabel,
            launcherLabel,
        ) + themeNames

        for (value in displayValues) {
            assertFalse("leftover Zentri in '$value'", zentri.containsMatchIn(value))
        }

        if (isKrotri) {
            assertEquals("Krotri Auth", BuildConfig.BRAND_NAME)
            assertEquals("Auth", launcherLabel)
            assertEquals("Krotri Account", BuildConfig.IDENTITY_NAME)
            assertEquals("Krotri Mail", BuildConfig.MAIL_NAME)
            assertEquals("Krotri, built on Ky\u00a0Technologies.", BuildConfig.OPERATOR_LINE)
            assertFalse("operatorLine must not claim a trade name", BuildConfig.OPERATOR_LINE.contains("trade name", ignoreCase = true))
            for (value in displayValues) {
                assertFalse("Krotri flavor (${BuildConfig.FLAVOR}) must not show Ky product name in '$value'", kyProductNames.containsMatchIn(value))
            }
            assertTrue("Krotri offers Heather", "Heather" in themeNames)
            assertFalse("Krotri does not offer Busnes", "Busnes" in themeNames)
        } else {
            assertEquals("KyAuth", BuildConfig.BRAND_NAME)
            assertEquals("KyAuth", launcherLabel)
            assertEquals("KyIdentity", BuildConfig.IDENTITY_NAME)
            assertEquals("KyPost", BuildConfig.MAIL_NAME)
            assertEquals("Built on Ky\u00a0Technologies.", BuildConfig.OPERATOR_LINE)
            for (value in displayValues) {
                assertFalse("Ky flavor (${BuildConfig.FLAVOR}) must not show Krotri in '$value'", krotri.containsMatchIn(value))
            }
            assertTrue("Ky offers Busnes", "Busnes" in themeNames)
            assertFalse("Ky does not offer Heather", "Heather" in themeNames)
        }
    }

    @Test
    fun onlyKrotriBuildsHaveTheServerAndEulaBuiltIn() {
        val built = listOf(
            BuildConfig.IDENTITY_SERVER,
            BuildConfig.REVIEW_PAIR_URL,
            BuildConfig.REVIEW_ORIGIN,
            BuildConfig.EULA_URL,
            BuildConfig.PRIVACY_URL,
        )
        if (isKrotri) {
            assertEquals(
                listOf(
                    "https://id.krotri.app",
                    "https://id.demo.krotri.app/review/pair",
                    "https://id.demo.krotri.app",
                    "https://krotri.com/eula.html",
                    "https://krotri.com/privacy.html",
                ),
                built,
            )
        } else {
            assertEquals(listOf("", "", "", "", "https://busnes.app/privacy.html"), built)
        }
    }

    @Test
    fun noHardcodedProductOrOldBrandNamesInResourcesOrSources() {
        val displayProducts = Regex("""\b(KyAuth|KyIdentity|KySignOn|KyPost|KyDrive|KyCalendar|KyNotes|KyMessages|KyVault|KyVerify|Krotri|Zentri)\b""")
        val zentriDomain = Regex("""zentri\.me""", RegexOption.IGNORE_CASE)
        fun isForbidden(text: String) = displayProducts.containsMatchIn(text) || zentriDomain.containsMatchIn(text)

        val strings = Regex("""<string name="(\w+)"[^>]*>([^<]*)<""").findAll(File("src/main/res/values/strings.xml").readText())
            .associate { it.groupValues[1] to it.groupValues[2] }
        assertTrue(strings.isNotEmpty())
        assertEquals(emptyMap<String, String>(), strings.filterValues(::isForbidden))
        assertTrue("app_name and identity_name are generated per flavor", strings.keys.none { it == "app_name" || it == "identity_name" })

        // Kotlin string literals, outside comments. Kept on purpose: the pairing-proof wire header,
        // the clipboard label KyAuth matches its own copies by, and the FCM log tag.
        val kept = setOf(
            "\"KyIdentity-Pairing-Proof\"",
            "\"KyAuth:\${UUID.randomUUID()}\"",
            "\"KyAuthMessagingService\"",
        )
        val literal = Regex(""""(?:[^"\\\n]|\\.)*"""")
        val sources = listOf("src/main", "src/gms", "src/fdroid", "src/krotri", "src/ky")
            .map(::File).filter { it.exists() }
            .flatMap { it.walkTopDown().filter { f -> f.extension == "kt" }.toList() }
        assertTrue(sources.size > 20)
        val offenders = sources.flatMap { f ->
            f.readLines().withIndex().filterNot { (_, l) -> l.trimStart().startsWith("//") || l.trimStart().startsWith("*") || l.trimStart().startsWith("/*") }
                .flatMap { (i, l) -> literal.findAll(l).map { it.value }.filter { isForbidden(it) && it !in kept }.map { "${f.name}:${i + 1}: $it" } }
        }
        assertEquals(emptyList<String>(), offenders)
    }

    @Test
    fun fdroidFastlaneMetadataIsKyBranded() {
        val dir = File("../fastlane/metadata/android/en-US")
        val forbidden = Regex("""\b(Krotri|Zentri)\b""", RegexOption.IGNORE_CASE)
        for (name in listOf("title.txt", "short_description.txt", "full_description.txt")) {
            val text = File(dir, name).readText()
            assertFalse("F-Droid metadata $name must not mention Krotri or Zentri", forbidden.containsMatchIn(text))
        }
    }
}
