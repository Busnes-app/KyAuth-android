package org.kysecurity.authenticator

import android.content.ActivityNotFoundException
import android.content.Intent
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.core.graphics.Insets
import androidx.core.net.toUri
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import kotlin.math.roundToInt

/**
 * [column] above the sign-in footer every Ky app shares: EULA and Privacy Policy (Krotri builds),
 * then the operator line on one line, scaled down rather than wrapped. The footer spans the
 * screen edge to edge and sits on the navigation bar, so [column] gets no bottom inset.
 */
internal fun MainActivity.withLegalFooter(column: View): LinearLayout = LinearLayout(this).apply {
    orientation = LinearLayout.VERTICAL
    setBackgroundColor(ThemeManager.color(context, R.color.ky_background))
    addView(column, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
    addView(legalFooter(), fullWidthParams())
    ViewCompat.setOnApplyWindowInsetsListener(this) { view, insets ->
        val bottom = insets.getInsets(WindowInsetsCompat.Type.systemBars()).bottom
        view.setPadding(0, 0, 0, bottom)
        insets.inset(Insets.of(0, 0, 0, bottom))
    }
}

private fun MainActivity.legalFooter() = LinearLayout(this).apply {
    id = R.id.legal_footer
    orientation = LinearLayout.VERTICAL
    gravity = Gravity.CENTER_HORIZONTAL
    setPadding(dp(16), 0, dp(16), dp(12))
    if (BuildConfig.EULA_URL.isNotEmpty()) {
        addView(LinearLayout(context).apply {
            id = R.id.legal_links
            addView(legalLink(getString(R.string.legal_eula), BuildConfig.EULA_URL))
            addView(legalLink(getString(R.string.legal_privacy), BuildConfig.PRIVACY_URL))
        }, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT))
    }
    addView(TextView(context).apply {
        id = R.id.legal_operator_line
        text = BuildConfig.OPERATOR_LINE
        maxLines = 1
        gravity = Gravity.CENTER
        setTextColor(ThemeManager.color(context, R.color.ky_muted))
        setAutoSizeTextTypeUniformWithConfiguration(sp(8f), sp(12f), maxOf(1, sp(0.5f)), TypedValue.COMPLEX_UNIT_PX)
    }, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(20)))
}

private fun MainActivity.legalLink(label: String, url: String) = TextView(this).apply {
    text = label
    textSize = 14f
    minHeight = dp(48)
    gravity = Gravity.CENTER
    setPadding(dp(12), 0, dp(12), 0)
    setTextColor(ThemeManager.color(context, R.color.ky_cyan))
    val ripple = TypedValue().also { context.theme.resolveAttribute(android.R.attr.selectableItemBackground, it, true) }
    setBackgroundResource(ripple.resourceId)
    setOnClickListener {
        try {
            startActivity(Intent(Intent.ACTION_VIEW, url.toUri()).addCategory(Intent.CATEGORY_BROWSABLE))
        } catch (_: ActivityNotFoundException) {
            Toast.makeText(context, R.string.about_no_browser, Toast.LENGTH_SHORT).show()
        }
    }
}

private fun MainActivity.sp(value: Float) =
    TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, value, resources.displayMetrics).roundToInt()
