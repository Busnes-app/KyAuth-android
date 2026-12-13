# Krotri Auth Android — Play Data safety draft

For `org.kysecurity.authenticator` 0.6.2 (11), `krotriPlayRelease`. This draft covers
the Play product only. Review the signed build, SDK disclosures and live policy
before submitting. See [App access](listing.md#app-access-for-play-review) for reviewer setup.

## Proposed Console answers

- **Collects data** — Yes. Users can generate local one-time codes without an
  account. Pairing, push, app sign-in and the Play QR scanner have additional data flows.
- **Encrypted in transit** — Yes for app connections. Release server requests
  require HTTPS. Firebase and ML Kit document transport encryption. Verify the
  configured UnifiedPush distributor separately.
- **Account creation** — Auth pairs an existing account. It does not create one.
- **Deletion** — Unpair requests device revocation and removes the local pairing.
  A required factor can prevent removal. If the request fails, the app explains
  that the server registration still needs removal. Other pairings and local codes
  survive. Verify the hosted deletion process and support URL separately before
  answering the Console deletion question. Removing a device does not delete an account.

| Data type | Collection and purpose | When |
| --- | --- | --- |
| Personal info → User IDs | Account ID for pairing and sign-in, account management and app functionality | Optional, when pairing or using app sign-in |
| Device or other IDs | Per-server installation ID, device name/model, public key and attestation, push endpoint or token, Firebase installation ID and scanner installation ID for app functionality and security | Pairing, push setup or scanning. Check SDK initialization on fresh and upgraded installs before confirming optionality |
| App info and performance → Diagnostics | Scanner latency, configuration, errors and SDK device metadata for diagnostics and analytics | Scanner or SDK use. Check current Google disclosures |
| App activity → Other actions | Approval or denial and selected digits for sign-in and fraud prevention | Optional, when answering a request |

Treat these as collected beyond ephemeral processing unless retention evidence
establishes otherwise. Proposed sharing answer is **No** where Google acts as a
service provider or the user explicitly initiates and expects the transfer (for
example, approving sign-in to another app). Confirm the applicable terms for the
hosted service, user-selected servers and push distributors before submission.

## Data flows to check

Source paths below are relative to `app/src/`.

- **Enrollment.** `main/.../pairing/PairingClient.kt` sends the registration
  fields above. QR/token pairing sends a proof header. PIN pairing sends the
  short-lived PIN over HTTPS. `ReviewPairing.kt` sends a reviewer code and app
  name to the dedicated demo endpoint only. Local demo requests are simulated.
- **Firebase.** `gms/AndroidManifest.xml` disables messaging auto-init by default.
  `PushTokenProvider.kt` enables it when requesting an FCM credential, which
  can happen before pairing completes. `MainActivity.kt` resumes existing FCM
  pairings. After switching the last FCM registration to UnifiedPush or clearing
  push state, `ChannelPush.forget()` disables auto-init and requests asynchronous
  token deletion. This does not prove deletion of the Firebase installation ID.
- **Delivery.** KyIdentity and its configured delivery service process the push
  token or endpoint. UnifiedPush uses a distributor chosen by the user. New
  FCM registrations and UnifiedPush use RFC 8291 encrypted challenges. Delivery
  services still observe routing and timing. Older FCM registrations without
  keys may expose challenge and device/user IDs until reconnect or re-pair.
  The username in a sealed request is encrypted. See `IncomingPush.kt`,
  `PushStore.kt` and `PushRefreshClient.kt`.
- **Approval and sign-in.** `MfaResponseClient.kt` sends the signed decision.
  `DeviceAssertion.kt` and `SignOnActivity.kt` support user-approved sign-in.
  A trusted calling app receives an ID token and account name via Android.
- **Local only.** TOTP entries, vault PIN and device private keys stay on the
  phone. Android handles biometric matching. Backup and device transfer are
  disabled. The Play QR scanner returns a decoded value through Google Play
  services. Review its diagnostics even though Auth has no camera permission.

## Release manifest and submission checks

The merged Play release manifest targets API 36 with minimum API 31. It requests
internet, network state, notifications, wake lock, C2DM receive, biometric and
fingerprint permissions and the app-specific dynamic receiver permission.
It does not request camera, location, advertising ID or broad package visibility.
Non-Play builds use a different scanner and request camera access.

Before promotion, compare the signed Play build with this inventory. Confirm
the Firebase sender/project and package signing restrictions with the operator.
The [live policy](https://krotri.com/privacy.html#app-auth) names Krotri Auth and
describes push tokens. Review Firebase installation IDs and scanner diagnostics
with the policy owner before submission, including retention and deletion. Test
local-only use, QR scanning, FCM pairing, reconnect,
switching delivery service and last-device removal on hardware.

## Sources

- Play Data safety definitions: https://support.google.com/googleplay/android-developer/answer/10787469
- Firebase Play data disclosure (FCM, Installations): https://firebase.google.com/docs/android/play-data-disclosure
- ML Kit / Google code scanner data disclosure: https://developers.google.com/ml-kit/android-data-disclosure
- Account deletion policy: https://support.google.com/googleplay/android-developer/answer/13327111
- App access (reviewer credentials): https://support.google.com/googleplay/android-developer/answer/15748846
- [Krotri privacy policy](https://krotri.com/privacy.html#app-auth)
