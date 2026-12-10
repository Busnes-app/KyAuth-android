package org.kysecurity.authenticator.pairing

/** Non-Play channels (github, fdroid) ship no Firebase; UnifiedPush is the only transport. */
object ChannelPush {
    fun fcmCredential(): Result<PushCredential> =
        Result.failure(IllegalStateException("This build has no Firebase; use UnifiedPush"))

    fun resume() = Unit

    fun forget() = Unit
}
