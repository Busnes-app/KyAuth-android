package org.kysecurity.authenticator.mfa

import android.Manifest
import android.app.Activity
import android.app.NotificationManager
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import androidx.core.app.ActivityCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat

/** Whether a sign-in request can be shown while the app is closed. A device test replaces the system's answers. */
object NotificationAccess {
    /** Android asks the person only from 13 on, and only until they have said no twice. */
    @Volatile internal var mayAsk: (Context) -> Boolean = ::systemMayAsk

    @Volatile internal var ask: (Activity) -> Unit = ::systemAsk

    /** False if the person turned off the app's notifications, or only the ones for sign-in requests. */
    @Volatile internal var shown: (Context) -> Boolean = ::systemShows

    internal fun systemMayAsk(context: Context): Boolean = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
        ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED

    internal fun systemAsk(activity: Activity) =
        ActivityCompat.requestPermissions(activity, arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQUEST)

    internal fun systemShows(context: Context): Boolean = NotificationManagerCompat.from(context).areNotificationsEnabled() &&
        context.getSystemService(NotificationManager::class.java).getNotificationChannel(IncomingPush.CHANNEL_ID)?.importance != NotificationManager.IMPORTANCE_NONE

    /** The app's page in Android's notification settings. */
    fun openSettings(activity: Activity) {
        val page = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, activity.packageName)
        try {
            activity.startActivity(page)
        } catch (_: ActivityNotFoundException) {
            // Every phone has this page; without one there is nothing to open.
        }
    }

    const val REQUEST = 1001
}
