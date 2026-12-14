package org.kysecurity.authenticator

import android.os.Bundle
import com.journeyapps.barcodescanner.CaptureActivity
import org.kysecurity.authenticator.security.secureWindow

/**
 * Shared ZXing activity declared in the main manifest for every distribution channel.
 * Secure its own window before ZXing creates the preview of TOTP and pairing credentials.
 */
class SecureCaptureActivity : CaptureActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        secureWindow(window)
        super.onCreate(savedInstanceState)
    }
}
