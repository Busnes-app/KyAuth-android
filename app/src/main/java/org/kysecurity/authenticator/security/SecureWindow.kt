package org.kysecurity.authenticator.security

import android.os.Build
import android.view.View
import android.view.Window
import android.view.WindowManager
import org.kysecurity.authenticator.BuildConfig

/** Hides other apps' windows while [window] shows, so none can cover what the user reads and taps. Needs `HIDE_OVERLAY_WINDOWS`. */
fun hideOverlays(window: Window) = window.setHideOverlayWindows(true)

/** Keeps a window out of screenshots, recordings and the recents thumbnail unless the build allows capture, and other apps' windows off it always. */
fun secureWindow(window: Window, allowScreenshots: Boolean = BuildConfig.ALLOW_SCREENSHOTS) {
    hideOverlays(window)
    if (!allowScreenshots) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
}

/**
 * From Android 14 on, only accessibility services declared as tools for people with disabilities can read
 * this view and what is in it, or act on it. Screen readers are; other apps' services are not.
 */
fun <T : View> T.onlyForAccessibilityTools(): T = apply {
    if (Build.VERSION.SDK_INT >= 34) setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES)
}
