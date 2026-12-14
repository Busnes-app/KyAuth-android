package org.kysecurity.authenticator

import android.content.Context
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.journeyapps.barcodescanner.ScanContract
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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
                    // Since the 5 Dec d/b/a line, both brands' lines fit one row once shrunk.
                    assertEquals("operator line rows", 1, line.lineCount)
                    assertWholeOperatorLine(line)
                    // Owner, 4 Dec: "Ky" and "Technologies" never on two lines.
                    assertOnOneRow(line, "Ky\u00a0Technologies")
                    assertAboveNavigationBar(line)
                    if (krotri) assertTrue("links sit above the operator line", links.bottom <= line.top)
                }
            }
        }
    }

    @Test fun installedScannerResolvesToPrivateCaptureActivity() {
        val intent = ScanContract().createIntent(context, ChannelQrScanner.options())
        val activity = checkNotNull(intent.resolveActivityInfo(context.packageManager, 0))
        assertEquals(context.packageName, activity.packageName)
        assertEquals(SecureCaptureActivity::class.java.name, activity.name)
        assertFalse(activity.exported)
    }

    @Test fun bothScansRequireConfirmationAndCanBeCancelled() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            for (purpose in ScanPurpose.entries) {
                scenario.onActivity { a ->
                    MainActivity::class.java.getDeclaredMethod("confirmQrScan", ScanPurpose::class.java)
                        .apply { isAccessible = true }.invoke(a, purpose)
                    @Suppress("UNCHECKED_CAST")
                    val dialog = (MainActivity::class.java.getDeclaredField("openDialogs")
                        .apply { isAccessible = true }.get(a) as Set<AlertDialog>).single()
                    assertEquals(a.getString(R.string.qr_camera_notice),
                        dialog.findViewById<TextView>(android.R.id.message)?.text?.toString())
                    dialog.getButton(AlertDialog.BUTTON_NEGATIVE).performClick()
                }
                InstrumentationRegistry.getInstrumentation().waitForIdleSync()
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
