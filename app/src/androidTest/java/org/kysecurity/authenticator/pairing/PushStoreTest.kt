package org.kysecurity.authenticator.pairing

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.authenticator.BuildConfig
import org.kysecurity.authenticator.security.SecurityWipe

// Shared state invariants run on every available transport; FCM-only workflows are explicit.
@RunWith(AndroidJUnit4::class)
class PushStoreTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val id = "p1"
    private val other = "p2"
    private val a = PushCredential(PushCredential.FCM, "token-a")
    private val b = PushCredential(PushCredential.FCM, "token-b")
    private val transports = if (BuildConfig.HAS_FCM) listOf(PushCredential.FCM, PushCredential.UNIFIED_PUSH)
        else listOf(PushCredential.UNIFIED_PUSH)

    private fun credential(transport: String, token: String) = if (transport == PushCredential.FCM)
        PushCredential(transport, token) else PushCredential(transport, "https://push.example.net/$token", "p256dh", "auth")

    /** What the transport's service records for [id]: FCM's token is the app's, UnifiedPush's endpoint the instance's. */
    private fun PushStore.changed(credential: PushCredential, paired: Boolean = true, id: String = this@PushStoreTest.id) =
        if (credential.transport == PushCredential.FCM) fcmTokenChanged(credential, if (paired) listOf(id) else emptyList())
        else endpointChanged(id, paired, credential)

    private fun storeFor(transport: String): PushStore {
        reset()
        return PushStore(context).apply { this.transport = transport }
    }

    @Before @After fun reset() {
        context.getSharedPreferences("push", Context.MODE_PRIVATE).edit().clear().commit()
        PairingStore(context).clear()
    }

    @Test fun rotationDuringARefreshStaysPending() {
        for (transport in transports) {
            val store = storeFor(transport)
            val first = credential(transport, "token-a")
            val second = credential(transport, "token-b")
            store.markRegistered(id, credential(transport, "token-0"))
            assertTrue(store.changed(first)) // refresh for A starts
            assertTrue(store.changed(second)) // B lands before A's 2xx
            store.markRegistered(id, first)
            assertEquals(first, store.registered(id))
            assertTrue(store.refreshPending(id))
        }
    }

    @Test fun acknowledgingTheLatestClearsPending() {
        for (transport in transports) {
            val store = storeFor(transport)
            val latest = credential(transport, "token-b")
            store.markRegistered(id, credential(transport, "token-0"))
            store.changed(latest)
            store.markRegistered(id, latest)
            assertFalse(store.refreshPending(id))
        }
    }

    @Test fun firstRegistrationIsNotPending() {
        for (transport in transports) {
            val store = storeFor(transport)
            val first = credential(transport, "token-a")
            // UnifiedPush's first endpoint arrives from its distributor, never from an ack.
            if (transport == PushCredential.UNIFIED_PUSH) store.changed(first, paired = false)
            store.markRegistered(id, first)
            assertFalse(store.refreshPending(id))
        }
    }

    @Test fun switchAwaitingItsEndpointStaysPending() {
        assumeTrue("FCM switching is absent from this build", BuildConfig.HAS_FCM)
        val store = PushStore(context)
        store.markRegistered(id, PushCredential(PushCredential.FCM, "token-0"))
        store.changed(a) // FCM refresh for A starts
        store.transport = PushCredential.UNIFIED_PUSH // switched; no endpoint yet
        store.markRegistered(id, a)
        assertTrue(store.refreshPending(id))
    }

    @Test fun fcmKeysSurviveStorageAndAreFreshPerPairing() {
        val store = PushStore(context)
        assertNull(store.fcmKeys(id))
        val first = store.newFcmKeys(id)
        assertEquals(first.p256dh, PushStore(context).fcmKeys(id)?.p256dh)
        assertEquals(first.auth, PushStore(context).fcmKeys(id)?.auth)
        assertEquals(first.p256dh, store.fcmKeysForRefresh(id).p256dh) // a refresh reuses this pairing's keys
        assertNotEquals(first.p256dh, store.newFcmKeys(id).p256dh)
        assertNull(store.fcmKeys(other))
    }

    @Test fun keyedPairingRefusesPlaintextAndIsNotStaleForItsOwnToken() {
        assumeTrue("FCM pairing is absent from this build", BuildConfig.HAS_FCM)
        val store = PushStore(context)
        val keys = store.newFcmKeys(id)
        store.markRegistered(id, a.withKeys(keys))
        assertFalse(store.refreshPending(id))
        assertFalse(store.acceptsPlaintextFcm(id))
        assertFalse(store.changed(a)) // onNewToken hands the token alone
        assertTrue(store.changed(b))
    }

    @Test fun keylessPairingUpgradesOnItsNextRefresh() {
        assumeTrue("Legacy FCM pairing is absent from this build", BuildConfig.HAS_FCM)
        val store = PushStore(context)
        store.markRegistered(id, a) // paired before KyAuth sent FCM keys
        assertTrue(store.acceptsPlaintextFcm(id))
        assertFalse(store.changed(a))
        val keys = store.fcmKeysForRefresh(id) // the refresh makes keys...
        assertTrue(store.acceptsPlaintextFcm(id)) // ...but KyIdentity has not taken them yet
        store.markRegistered(id, a.withKeys(keys)) // its 2xx
        assertEquals(keys.p256dh, store.registered(id)?.p256dh)
        assertFalse(store.refreshPending(id))
        assertFalse(store.acceptsPlaintextFcm(id))
    }

    @Test fun forgottenUnifiedPushEndpointIsNotReused() {
        val store = PushStore(context)
        val up = credential(PushCredential.UNIFIED_PUSH, "up")
        store.changed(up, paired = false)
        assertEquals(up, store.unifiedPushCredential(id))
        store.forgetUnifiedPush(id)
        assertNull(store.unifiedPushCredential(id))
    }

    @Test fun lateAcknowledgementDoesNotRestoreARetiredEndpoint() {
        val store = PushStore(context)
        val up = credential(PushCredential.UNIFIED_PUSH, "up")
        store.transport = PushCredential.UNIFIED_PUSH
        store.changed(up) // refresh for up starts
        if (BuildConfig.HAS_FCM) store.transport = PushCredential.FCM
        store.forgetUnifiedPush(id) // "Use Firebase"
        store.transport = PushCredential.UNIFIED_PUSH // and back, awaiting a fresh endpoint
        store.markRegistered(id, up) // the old refresh's 2xx lands
        assertNull(store.unifiedPushCredential(id))
        assertTrue(store.refreshPending(id))
    }

    @Test fun pairingsKeepSeparateEndpointsAndRegistrations() {
        val store = storeFor(PushCredential.UNIFIED_PUSH)
        val mine = credential(PushCredential.UNIFIED_PUSH, "mine")
        val theirs = credential(PushCredential.UNIFIED_PUSH, "theirs")
        store.changed(mine, paired = false)
        store.changed(theirs, paired = false, id = other)
        store.markRegistered(id, mine)
        assertEquals(mine, store.unifiedPushCredential(id))
        assertEquals(theirs, store.unifiedPushCredential(other))
        assertNull(store.registered(other))
        store.markBroken(other, "gone")
        assertNull(store.unifiedPushCredential(other))
        assertEquals(mine, store.unifiedPushCredential(id)) // one instance breaking leaves the other
        assertTrue(store.changed(credential(PushCredential.UNIFIED_PUSH, "mine-2")))
        assertFalse(store.refreshPending(other))
        store.forget(id)
        assertNull(store.registered(id))
        assertNull(store.unifiedPushCredential(id))
        assertEquals(setOf(other), store.ids())
    }

    @Test fun newFcmTokenMarksEveryPairingStale() {
        assumeTrue("FCM is absent from this build", BuildConfig.HAS_FCM)
        val store = storeFor(PushCredential.FCM)
        store.markRegistered(id, a.withKeys(store.newFcmKeys(id)))
        store.markRegistered(other, a.withKeys(store.newFcmKeys(other)))
        assertTrue(store.fcmTokenChanged(b, listOf(id, other)))
        assertTrue(store.refreshPending(id))
        assertTrue(store.refreshPending(other))
        assertNotEquals(store.fcmKeys(id)?.p256dh, store.fcmKeys(other)?.p256dh)
    }

    @Test fun failedPairingsEndpointIsNotOfferedToAnotherServer() {
        val first = PushCredential(PushCredential.UNIFIED_PUSH, "https://push.example.net/first", "p256dh-1", "auth-1")
        val x = PairingStore(context).idFor("https://x.example")
        PushStore(context).endpointChanged(x, paired = false, first) // staged before the QR scan
        SecurityWipe.stagePairing(context, x, "https://x.example") // the attempt that reaches X, then fails
        assertEquals(first, PushStore(context).unifiedPushCredential(x)) // a retry with X keeps it
        SecurityWipe.stagePairing(context, PairingStore(context).idFor("https://x.example:443/"), "https://x.example")
        assertEquals(first, PushStore(context).unifiedPushCredential(x))

        val y = PairingStore(context).idFor("https://y.example")
        SecurityWipe.stagePairing(context, y, "https://y.example")
        val offered = PushStore(context).unifiedPushCredential(y)
        assertNotEquals(first.token, offered?.token)
        assertNotEquals(first.auth, offered?.auth)
        assertNotEquals(first.p256dh, offered?.p256dh)
    }

    @Test fun removedPairingsEndpointIsNotOfferedToAnotherServer() {
        val first = PushCredential(PushCredential.UNIFIED_PUSH, "https://push.example.net/first", "p256dh-1", "auth-1")
        val store = PairingStore(context)
        val x = store.idFor("https://x.example")
        PushStore(context).endpointChanged(x, paired = false, first)
        store.save(PairedAccount("https://x.example", "d1", "Pixel", id = x)) // e.g. a migrated pairing, never staged
        store.remove(x) // a failed re-pair forgets it locally; X still holds the endpoint
        val y = store.idFor("https://y.example")
        assertEquals(x, y)
        SecurityWipe.stagePairing(context, y, "https://y.example")
        assertNull(PushStore(context).unifiedPushCredential(y))
    }

    @Test fun singlePairingStateMovesToItsPairing() {
        PairingStore(context).save(PairedAccount("https://id.example.com", "d1", "Pixel"))
        val keys = PushStore(context).newFcmKeys("scratch").encode() // sealed the way an older build stored it
        val sealed = context.getSharedPreferences("push", Context.MODE_PRIVATE).getString("scratch/fcm_keys", null)
        context.getSharedPreferences("push", Context.MODE_PRIVATE).edit().clear()
            .putString("transport", PushCredential.UNIFIED_PUSH)
            .putString("up_transport", PushCredential.UNIFIED_PUSH).putString("up_token", "https://push.example.net/up")
            .putString("up_p256dh", "p256dh").putString("up_auth", "auth")
            .putString("registered_transport", PushCredential.UNIFIED_PUSH).putString("registered_token", "https://push.example.net/up")
            .putString("registered_p256dh", "p256dh").putString("registered_auth", "auth")
            .putBoolean("refresh_pending", true).putString("broken", "stopped").putString("fcm_keys", sealed)
            .commit()
        val store = PushStore(context)
        val legacy = PairedAccount.LEGACY_ID
        assertEquals("https://push.example.net/up", store.registered(legacy)?.token)
        assertTrue(store.refreshPending(legacy))
        assertEquals("stopped", store.broken(legacy))
        assertEquals(keys, store.fcmKeys(legacy)?.encode())
        assertEquals(setOf(legacy), store.ids())
        assertEquals(PushCredential.UNIFIED_PUSH, store.transport)
    }

    @Test fun pairingWithoutTheFirstInstanceMustReconnect() {
        PairingStore(context).save(PairedAccount("https://id.example.com", "d1", "Pixel", id = "uuid"))
        context.getSharedPreferences("push", Context.MODE_PRIVATE).edit().clear()
            .putString("transport", PushCredential.UNIFIED_PUSH)
            .putString("up_transport", PushCredential.UNIFIED_PUSH).putString("up_token", "https://push.example.net/up")
            .putString("up_p256dh", "p256dh").putString("up_auth", "auth")
            .commit()
        val store = PushStore(context)
        assertEquals("https://push.example.net/up", store.unifiedPushCredential(PairedAccount.LEGACY_ID)?.token)
        assertNull(store.unifiedPushCredential("uuid"))
        assertTrue(store.refreshPending("uuid"))
    }

    /** Single-pairing push prefs holding only a UnifiedPush endpoint, as an older build leaves them. */
    private fun legacyEndpoint() = context.getSharedPreferences("push", Context.MODE_PRIVATE).edit().clear()
        .putString("transport", PushCredential.UNIFIED_PUSH)
        .putString("up_transport", PushCredential.UNIFIED_PUSH).putString("up_token", "https://push.example.net/legacy")
        .putString("up_p256dh", "p256dh-legacy").putString("up_auth", "auth-legacy")
        .commit()

    @Test fun unpairedLegacyEndpointIsNotOfferedToTheNextPairing() {
        legacyEndpoint() // an older build's failed pairing may already have sent it to some server
        PushStore(context)
        val id = PairingStore(context).idFor("https://y.example")
        SecurityWipe.stagePairing(context, id, "https://y.example")
        val offered = PushStore(context).unifiedPushCredential(id)
        assertNotEquals("https://push.example.net/legacy", offered?.token)
        assertNotEquals("auth-legacy", offered?.auth)
        assertNotEquals("p256dh-legacy", offered?.p256dh)
    }

    @Test fun pairedLegacyEndpointStaysWithItsServerOnly() {
        PairingStore(context).save(PairedAccount("https://x.example", "d1", "Pixel"))
        legacyEndpoint()
        PushStore(context)
        SecurityWipe.stagePairing(context, PairedAccount.LEGACY_ID, "https://x.example") // a re-pair keeps it
        assertEquals("https://push.example.net/legacy", PushStore(context).unifiedPushCredential(PairedAccount.LEGACY_ID)?.token)
        PairingStore(context).remove(PairedAccount.LEGACY_ID)
        SecurityWipe.stagePairing(context, PairingStore(context).idFor("https://y.example"), "https://y.example")
        assertNull(PushStore(context).unifiedPushCredential(PairedAccount.LEGACY_ID))
    }

    @Test fun unpairedStateKeepsOnlyTheEndpoint() {
        context.getSharedPreferences("push", Context.MODE_PRIVATE).edit().clear()
            .putString("up_transport", PushCredential.UNIFIED_PUSH).putString("up_token", "https://push.example.net/up")
            .putString("up_p256dh", "p256dh").putString("up_auth", "auth")
            .putString("registered_transport", PushCredential.FCM).putString("registered_token", "t")
            .commit()
        val store = PushStore(context)
        assertEquals(setOf(PairedAccount.LEGACY_ID), store.ids())
        assertNull(store.registered(PairedAccount.LEGACY_ID))
    }
}
