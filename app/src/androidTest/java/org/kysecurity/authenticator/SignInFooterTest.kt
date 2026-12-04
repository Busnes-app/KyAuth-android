package org.kysecurity.authenticator

import android.content.Context
import android.util.TypedValue
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.authenticator.pairing.PairingStore
import java.io.File

/** The first-run pairing screen as drawn, and which builds ask for a server address. */
@RunWith(AndroidJUnit4::class)
class SignInFooterTest {
    @get:org.junit.Rule val showOverKeyguard = ShowOverKeyguard()

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val krotri = BuildConfig.BRAND_PROFILE == "krotri"

    @Before fun fresh() {
        PairingStore(context).clear()
        File(context.filesDir, "totp_vault.bin").delete()
        context.getSharedPreferences("app_lock", Context.MODE_PRIVATE).edit().putBoolean("local_use", false).commit()
    }

    @After fun cleanup() = PairingStore(context).clear()

    @Test fun operatorLineIsOneLinePinnedToTheBottom() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            InstrumentationRegistry.getInstrumentation().waitForIdleSync()
            scenario.onActivity { a ->
                val footer = a.findViewById<View>(R.id.legal_footer)
                val screen = footer.parent as ViewGroup
                val line = a.findViewById<TextView>(R.id.legal_operator_line)
                val links = a.findViewById<View>(R.id.legal_links)
                assertEquals(BuildConfig.OPERATOR_LINE, line.text.toString())
                assertEquals(1, line.lineCount)
                assertTrue("operator line is cut off", line.paint.measureText(BuildConfig.OPERATOR_LINE) <= line.width - line.totalPaddingLeft - line.totalPaddingRight)
                assertEquals("footer is not at the bottom", screen.height - screen.paddingBottom, footer.bottom)
                if (krotri) {
                    assertEquals(View.VISIBLE, links.visibility)
                    assertTrue("links sit above the operator line", links.bottom <= line.top)
                } else {
                    assertNull("Ky builds link no Krotri pages", links)
                }
            }
        }
    }

    @Test fun narrowScreenAtTheLargestFontWrapsTheWholeLine() {
        LargeFontNarrowScreen().use {
            ActivityScenario.launch(MainActivity::class.java).use { scenario ->
                InstrumentationRegistry.getInstrumentation().waitForIdleSync()
                scenario.onActivity { a ->
                    val line = a.findViewById<TextView>(R.id.legal_operator_line)
                    val links = a.findViewById<View>(R.id.legal_links)
                    assertEquals(BuildConfig.OPERATOR_LINE, line.text.toString())
                    // Krotri's line overflows 360dp even at 8sp with font scale 2, so it wraps once, at 8sp; Ky's shorter line still fits.
                    assertEquals("operator line rows", if (krotri) 2 else 1, line.lineCount)
                    if (krotri) assertEquals(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, 8f, a.resources.displayMetrics), line.textSize, 0.5f)
                    assertWholeOperatorLine(line)
                    // Owner, 4 Dec: "busnes.app" and "LLC" never on two lines; nor "Ky" and "Technologies".
                    if (krotri) assertOnOneRow(line, "busnes.app\u00a0LLC")
                    assertOnOneRow(line, "Ky\u00a0Technologies")
                    assertAboveNavigationBar(line)
                    if (krotri) assertTrue("links sit above the operator line", links.bottom <= line.top)
                }
            }
        }
    }

    @Test fun onlyKyBuildsAskForAServerAddress() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { a ->
                MainActivity::class.java.getDeclaredMethod("showManualPairingDialog").apply { isAccessible = true }.invoke(a)
                @Suppress("UNCHECKED_CAST")
                val dialog = (MainActivity::class.java.getDeclaredField("openDialogs").apply { isAccessible = true }.get(a) as Set<AlertDialog>).single()
                val hints = inputs(checkNotNull(dialog.window).decorView).map { it.hint.toString() }
                assertEquals(!krotri, hints.any { it.startsWith("Server URL") })
                assertTrue(hints.contains("Pairing Token or PIN"))
                dialog.dismiss()
            }
        }
    }

    private fun inputs(view: View): List<EditText> = buildList {
        if (view is EditText) add(view)
        if (view is ViewGroup) for (i in 0 until view.childCount) addAll(inputs(view.getChildAt(i)))
    }
}
