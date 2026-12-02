package org.kysecurity.authenticator

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Display names come from ky-ui's brand-build.json; the old names stay only in identifiers. Runs from app/. */
class BrandTest {
    private fun native(product: String) =
        JSONObject(File("brand-build.json").readText()).getJSONObject("products").getJSONObject(product).getJSONObject("native")

    @Test
    fun buildConfigNamesComeFromBrandBuild() {
        assertEquals(native("kyauth").getString("name"), BuildConfig.BRAND_NAME)
        assertEquals(native("kyidentity").getString("name"), BuildConfig.IDENTITY_NAME)
    }

    @Test
    fun noUserVisibleTextNamesTheOldProducts() {
        val legacy = Regex("""\b(KyAuth|KyIdentity|KySignOn)\b""")
        val strings = Regex("""<string name="(\w+)"[^>]*>([^<]*)<""").findAll(File("src/main/res/values/strings.xml").readText())
            .associate { it.groupValues[1] to it.groupValues[2] }
        assertTrue(strings.isNotEmpty())
        assertEquals(emptyMap<String, String>(), strings.filterValues { legacy.containsMatchIn(it) })
        assertTrue("app_name and identity_name are generated", strings.keys.none { it == "app_name" || it == "identity_name" })

        // Kotlin string literals, outside comments. Kept on purpose: the pairing-proof wire header
        // and the clipboard label KyAuth matches its own copies by.
        val kept = setOf("\"KyIdentity-Pairing-Proof\"", "\"KyAuth:\${UUID.randomUUID()}\"")
        val literal = Regex(""""(?:[^"\\\n]|\\.)*"""")
        val sources = listOf("src/main", "src/gms", "src/fdroid").flatMap { File(it).walkTopDown().filter { f -> f.extension == "kt" }.toList() }
        assertTrue(sources.size > 20)
        val offenders = sources.flatMap { f ->
            f.readLines().withIndex().filterNot { (_, l) -> l.trimStart().startsWith("//") || l.trimStart().startsWith("*") || l.trimStart().startsWith("/*") }
                .flatMap { (i, l) -> literal.findAll(l).map { it.value }.filter { legacy.containsMatchIn(it) && it !in kept }.map { "${f.name}:${i + 1}: $it" } }
        }
        assertEquals(emptyList<String>(), offenders)
    }
}
