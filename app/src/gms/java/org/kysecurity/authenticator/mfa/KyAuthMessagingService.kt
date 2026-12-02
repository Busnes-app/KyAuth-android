package org.kysecurity.authenticator.mfa

import android.util.Log
import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage
import org.kysecurity.authenticator.pairing.PairingStore
import org.kysecurity.authenticator.pairing.PushCredential
import org.kysecurity.authenticator.pairing.PushStore

class KyAuthMessagingService : FirebaseMessagingService() {
    override fun onNewToken(token: String) {
        val ids = PairingStore(this).accounts().map { it.id }
        if (PushStore(this).fcmTokenChanged(PushCredential(PushCredential.FCM, token), ids)) IncomingPush.notifyReconnect(this)
    }

    override fun onMessageReceived(message: RemoteMessage) {
        if (!IncomingPush.handleFcm(this, message.data)) Log.w(TAG, "Dropping FCM message that no pairing accepts")
    }

    private companion object {
        const val TAG = "KyAuthMessagingService"
    }
}
