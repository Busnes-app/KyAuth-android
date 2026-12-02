package org.kysecurity.authenticator

import android.content.Context
import androidx.annotation.StringRes

/** A string resource with the app name as %1$s and the identity server as %2$s, then [args] from %3$. */
fun Context.branded(@StringRes id: Int, vararg args: Any): String =
    getString(id, BuildConfig.BRAND_NAME, BuildConfig.IDENTITY_NAME, *args)
