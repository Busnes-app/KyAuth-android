# KyAuth Android Client

KyAuth is the native Android authenticator for the KySecurity suite.

## Purpose

KyAuth pairs an Android device with KyIdentity. It stores TOTP entries in an encrypted local AES-256-GCM vault file, with or without a pairing. It also provides a local biometric lock and an optional PIN unlock.

## Current product contract

- Display names, operator line and default theme come from ky-ui’s per-brand files (`app/brand-build-krotri.json` for `krotri`; `app/brand-build.json` for `ky`). Brand is independent of distribution channel: `krotri` (`krotriPlay`, `krotriGithub`, `krotriFdroid`) ships Krotri Auth (launcher label Auth, Krotri Account, Krotri Mail, Heather default theme, Krotri launcher icons and hero artwork in `app/src/krotri/res/`, Play listing art in `store/play/en-US/images/`, operator line `"Krotri, built on Ky Technologies."`); `ky` (`kyGithub`, `kyFdroid`) ships KyAuth (launcher label KyAuth, KyIdentity, KyPost, Busnes default theme, Ky launcher icons in `app/src/main/res/`, F-Droid listing in `fastlane/metadata/android/en-US/`, `"Built on Ky Technologies."`). Gradle tracks both files as configuration inputs; keep Android account and package identifiers unchanged. `BrandTest` enforces per-brand isolation and Play-only `HAS_FCM`, and the `device` workflow captures a per-brand demo-mode screenshot set (`scripts/capture-screenshots.sh`).
- `krotri` builds (`krotriPlay`, `krotriGithub`, `krotriFdroid`) have their identity server built in (`IDENTITY_SERVER`, `https://id.krotri.app`): manual pairing never asks them for a server address; both Ky variants still do. In `krotri` builds only, manual pairing also accepts a `KR-` store-review code (100+ bits of Crockford base32; `pairing/ReviewPairing.kt`) via `ManualPairingRouter` and `ReviewPairingClient`: the code is sent only to the compiled-in `REVIEW_PAIR_URL` (`https://id.demo.krotri.app/review/pair`), malformed `KR-` codes fail closed locally, normal codes never route to `REVIEW_ORIGIN`, and the returned payload must parse with `QrPairingParser` and match `REVIEW_ORIGIN` (`PairingEndpoint.requireExactOrigin`) before entering the normal pairing flow. The first-run screen ends with the sign-in footer every Ky app shares (`LegalFooter.kt`): EULA and Privacy Policy on `krotri` builds only, then the operator line at the bottom (`OperatorLineView`: one line from 12sp down to 8sp, wrapped at 8sp only when that still overflows, never clipped). `SignInFooterTest` checks both on a device, including a 360dp screen at font scale 2.0 (`LargeFontNarrowScreen`). The `device` workflow captures a per-brand demo-mode screen gallery (`scripts/capture-screenshots.sh`: phone and tablet, light and dark on both `KrotriPlay` and `KyFdroid`, with an offline `index.html` and step summary link).
- Pairing accepts a short-lived KyIdentity QR payload or manual server details.
- Release builds require HTTPS. Debug builds permit loopback HTTP only.
- App-owned HTTPS uses `pairing/ServerTls.kt`: native context-aware trust validation, then actual RSA >=2048 or EC >=256 bits across the evaluated chain including its selected anchor. Missing chain/hostname and unknown keys fail closed; native hostname and pin checks remain enabled. SDK transports keep their own TLS. See `docs/native-tls-evidence.md` for qualified runtime scope and CT limits. KyAuth does not pin KyIdentity's certificate (decided 2026-11-16, after a request-by-request audit): approvals, push refreshes and revokes are device-signed and bound, so they stay safe without one. What an attacker holding a phone-trusted certificate for the KyIdentity host still gains is listed in `docs/ASSURANCE-CASE.md` (Trust boundaries, item 1) and under Outstanding security work. A new request that changes server state must carry a device-key signature over a domain-separated message binding origin and device; a reply field must never grant anything on its own.
- The optional registration URL must use the same origin as the pairing server.
- QR/token pairing uses pairing proof v1 (`pairing/PairingProof.kt`; needs a KyIdentity with pairing proof v1, so KyIdentity ships first). The body carries `userId` and never `pairingToken` or `pinCode`; header `KyIdentity-Pairing-Proof` is base64url-no-pad HMAC-SHA256 under K = HMAC-SHA256(key = token, message `kyidentity-pair-key/1`), never SHA-256(token), which is KyIdentity's stored `token_hash`, of `kyidentity-pair/1\n{origin}\n{body}`, `origin` being `MfaMessage.origin(serverUrl)` and `body` the exact bytes sent. A 2xx is trusted only if its single `KyIdentity-Pairing-Proof` header equals HMAC(K, `kyidentity-pair-reply/1\n{origin}\n{base64url(SHA-256(body))}\n{response bytes}`), compared with `MessageDigest.isEqual` before anything is parsed or saved; else "The server's pairing reply could not be verified." A token without a user ID is refused before the key is replaced. PIN pairing (no token) is unchanged and sends `pinCode` and `userId` without a header. Golden vectors are in `PairingProofTest`; the prefixes are a wire contract with KyIdentity.
- Each pairing generates a fresh P-256 device signing key (its own alias, below) with an attestation challenge `SHA-256("kyidentity-attest-v1|" + cred)` (`AttestationChallenge`; cred is `pair1:` + hex(K) for a token, `{userId}|{pin}` for a PIN), StrongBox first, TEE fallback, plain key when the device cannot attest. The registration request carries the attestation chain (`attestation`, base64 DER, leaf first); KyIdentity grades it `none`/`tee`/`strongbox` and returns `device.attestedLevel` and `device.bootState`, which `PairedAccount` stores and Settings shows, with an `attestationReason` (`AttestationReason`: server silent, keystore software-only, or chain not accepted) that lets the `none` hint say whether pairing again can help. Re-pairing rotates the key: the old key is deleted before registration, so a failed re-pair clears the local pairing and system account, because the phone has already deleted the key; the user pairs again. Settings shows the boot state on its own line. Only an attested device earns MFA-grade sign-on; see the attestation spec.
- Frozen identifier, kept through the KyIdentity rename: the Keystore alias `kysignon-device-signing-v1` (renaming it orphans every paired device's key). Rename nothing the Keystore already holds. It stays the key of the pairing migrated from single-pairing builds (pairing id `default`); every other pairing's key is `kysignon-device-signing-v1-<id>` (`DeviceSigningKey.alias`).
- Pairings: KyAuth pairs with several KyIdentity servers. `PairingStore` keeps a JSON list under `pairing_store` key `pairings`, at most one per server origin (`MfaMessage.origin`). Each `PairedAccount` has a local `id`, never sent, that names its device key; a re-pair of a known server keeps its id, so it rotates that key in place. The single pairing of older builds (flat keys) migrates once, in one commit, with id `default`; an incomplete one is dropped. Any flat key next to a list means a downgraded build ran (it rewrote the shared push state and the frozen key): the list is dropped with its keys, and that build's pairing, if it still has one, becomes the only entry. `deviceIdentifier(serverUrl)` is per origin (`installation_ids`), stable across unpair because KyIdentity upserts a device by (user, identifier), and different per server so servers cannot link the phone; the old phone-wide `installation_id` moves to the migrated pairing's origin. A new server's pairing takes id `default` while no pairing holds it, else `next_id`, stored until that pairing is saved (`newId`), so its UnifiedPush instance can be registered before the QR is scanned. Push credentials are bound to the server they are offered to (`staged_origins`): before an attempt sends anything, `SecurityWipe.stagePairing` retires an id's UnifiedPush instance and push state if they were last offered to another server (a failed or interrupted attempt, or a removed pairing, which `remove` stages to its server), so that server gets a fresh endpoint and keys and the two cannot link the phone; retired before staging, so an attempt that dies in between retires them again. Settings shows one card per server (its sign-on, attestation and push state, Restore system account, Unpair) and "Add <identity> server", which shows the pairing screen while paired (no local-use or demo option there; Back returns). Pairing a new server keeps the others. Unpairing one server while others remain drops only its pairing: its UnifiedPush instance and push state, request, key and system account; unpairing the last one clears push entirely, as before. A failed pairing deletes its own new key unless that pairing id is still stored, and clears only its own server's pairing when that one's keys were replaced.
- TOTP entries live in `totp_vault.bin` (`TotpVault`): version byte `0x01` || 12-byte random nonce
  (fresh per save) || AES-256-GCM ciphertext and 16-byte tag over a JSON array of every
  `TotpEntry` field; AAD is UTF-8 `kyauth-totp-v1` || version. Writes are atomic. A missing file
  is an empty vault; any other unreadable file throws `TotpVaultException`, KyAuth stays locked
  and says so, and `changeTotpEntries` refuses to write a list that did not come from a successful
  load. The KDBX vault was replaced with no migration: its `totp_vault.kdbx` is deleted on load.
- The TOTP vault uses an app-private file and an independent random vault key.
- New QR/manual enrolments and replacement secrets require at least 10 decoded
  bytes (80 bits). Code generation enforces the same floor for every HMAC algorithm.
  Keys of 10-15 bytes work and their card shows a short-key warning: the issuer
  chooses the length, and RFC 4226's 128-bit minimum binds the issuer (owner
  decision, KyAuth-iOS Q1 B). `TotpEntry` keeps structural validation so old weak vault
  records still load; never discard or rewrite them to satisfy the key policy.
  Their cards show re-enrolment guidance with no code/copy countdown. Metadata edits
  preserve the unchanged secret byte-for-byte; changing it requires a strong issuer
  secret. Demo fixtures use compliant public test keys.
- The TOTP vault key is wrapped by `VaultKek`, an authentication-bound Keystore RSA-OAEP key
  (`setUserAuthenticationRequired(true)`, per-use), as `{"totp": base64}`. Wrapping needs no prompt;
  unwrapping requires a `BiometricPrompt.CryptoObject`. A device without a secure lock screen cannot
  use KyAuth.
- The app locks when it moves to the background. It clears in-memory TOTP data and zeroes the vault
  key arrays; a copied code is left to its expiry (below). App lock clears and dismisses open dialogs, including unsaved
  forms and revealed secrets, in every open KyAuth window (`AppLockManager.onLock`), not only the one that locked.
  Each vault change is applied to the list read from the file at that moment, never to a window's
  older copy, so one window cannot overwrite another's change; editing an entry deleted elsewhere is refused.
  A notification tap reuses an open KyAuth (`FLAG_ACTIVITY_SINGLE_TOP`).
- The PIN ("Allow PIN unlock") is an optional alternative unlock, not a second factor: biometrics or the device credential still unlock on their own, and the PIN alone unlocks too (it wraps a second copy of the vault key under PBKDF2 over the PIN). Failed PIN attempts use delays of 0, 5, 30, and 300 seconds. The fifth failure wipes local data.
- KyAuth works without KyIdentity. The enrolment screen offers "Use KyAuth without KyIdentity" (`local_use` in `app_lock` prefs, cleared only by a wipe). An unpaired phone with a vault file, or that choice, gets the lock screen, Vault and Settings; the pairing-only parts (push requests and their banner, delivery settings, sign-on, Unpair) are replaced by a Settings card "Pair with KyIdentity", which shows enrolment until paired or the user goes back. Unpair keeps the vault and its key, so the codes stay reachable. The automatic unlock prompt and UnifiedPush distributor request run only for the screen they serve: the prompt where the vault shows, the distributor request on enrolment.
- Release builds disable screenshots and Android backup.
- Demo mode (`DemoMode`, for Play review) is offered only on the enrollment screen and ends
  if a pairing exists. It shows fixed demo TOTP entries, raises a simulated push every 15 s while
  unlocked in the foreground, and supports locking into the lock screen (`Lock` tab, in-memory
  `demoLocked` state; tapping unlock returns to the demo without Keystore/biometrics and `Exit demo`
  returns to enrollment). It uses no network, vault, Keystore, pairing store or push store. Edits
  stay in memory, Settings offers only theme, About and Exit demo, and the server is `demo.kyidentity.invalid`.
- A copied TOTP code is marked sensitive (`ClipDescription.EXTRA_IS_SENSITIVE`) and clears when its
  code period ends, only if it is still the clip: something copied later stays. Android hides the
  clipboard from an unfocused app, so with KyAuth in the background the clear waits for KyAuth's next
  window focus. Locking leaves it, since leaving KyAuth to paste locks it.
- TOTP entries have no backup, export or sync, by decision: losing the phone loses its TOTP
  entries. KyIdentity access recovers through recovery codes or an admin MFA reset.
- Build flavors (dimensions `brand` × `channel`): `brand` is `krotri` (default) or `ky`; `channel` is `play` (default), `github`, or `fdroid`. `androidComponents.beforeVariants` disables only `kyPlay`, leaving five valid variants: `krotriPlay`, `krotriGithub`, `krotriFdroid`, `kyGithub`, and `kyFdroid`. All five keep applicationId `org.kysecurity.authenticator`: KyIdentity pins attestation to it and the `org.kysecurity.identity` account type has one owner. Firebase and `firebase.xml` live in `src/gms` (`play` channel only, via `gmsImplementation`); every non-Play variant (`krotriGithub`, `krotriFdroid`, `kyGithub`, `kyFdroid`) ships no Google Play code, shares `src/fdroid` and uses UnifiedPush only. All channels declare CAMERA and scan with ZXing in `SecureCaptureActivity`, its own window, which `secureWindow` marks `FLAG_SECURE` in release like every KyAuth window that can show a secret. `BuildConfig.HAS_FCM` says which (`true` only on `play`). CI fails if `krotriGithubReleaseRuntimeClasspath`, `krotriFdroidReleaseRuntimeClasspath`, `kyGithubReleaseRuntimeClasspath`, or `kyFdroidReleaseRuntimeClasspath` resolves `com.google.firebase`, `com.google.android.gms`, or `com.google.mlkit`, or if `kyPlay` outputs exist.
- Push transports: FCM or UnifiedPush (connector 3.3.5, one instance per pairing, named by its pairing id, so each server gets its own endpoint and keys). Settings "Sign-in request delivery" picks one for the app on `play` (Firebase by default); non-Play channels (`github`, `fdroid`) show their distributor and status. `PushStore` (prefs `push`) holds the app's selected transport and FCM token (`onNewToken`; a new token marks every pairing stale), and per pairing id under `{id}/`: its instance's UnifiedPush endpoint and RFC 8291 keys (saved on `onNewEndpoint` whether or not paired) and broken reason, the registered credential (written only after KyIdentity's 2xx), a refresh-pending flag and FCM keys. The single-pairing layout of older builds migrates once: the endpoint and broken reason to instance `default`, the rest to the one pairing (dropped when unpaired); a pairing whose id is not `default` is marked to reconnect on UnifiedPush. The migrated endpoint is staged first to the server it was offered to: the pairing's, or, when unpaired, an unknown server (`stage(id, null)`; an older build's failed pairing may have sent it), so every next pairing retires it (unregister, forget) before offering its own. The FCM token is shared by every server, so servers on FCM can link the phone by it; UnifiedPush endpoints cannot. Acknowledging a credential clears pending only if it is still the selected transport's latest, so a rotation that lands mid-refresh stays pending. Settings "Choose distributor" always opens the connector's picker (`tryPickDistributor`). Pairing resolves the push credential before the device key is replaced; an unpaired UnifiedPush device asks for a distributor when KyAuth opens (once per activity), so the endpoint usually exists before the 90 s pairing QR is scanned; with still no endpoint, Pair starts distributor selection and asks the user to retry. Registration sends `pushToken` (the endpoint URL for UnifiedPush), `pushTransport` (`fcm`|`unifiedpush`), `pushP256dh` and `pushAuth`. UnifiedPush keys are the connector's. FCM keys (`PushKeys`: P-256 key and 16-byte auth secret, base64url without padding, as KyAuth iOS sends) are KyAuth's own: generated fresh at every pairing (`PushStore.newFcmKeys`) and stored in `push` prefs as `{id}/fcm_keys`, sealed by `PushKeyWrap` under the Keystore AES-256-GCM key `kyauth_fcm_push_keys`. That key is bound to no authentication and no unlocked state, because pushes are opened while the phone is locked. Unpair and wipe delete them with the `push` prefs. `PushStore` stores the FCM token alone and joins it to the keys when it compares against the registered credential.
- A new FCM token or UnifiedPush endpoint that differs from the registered one, or a transport change while paired, marks refresh pending and posts "Reconnect sign-in requests". UnifiedPush unregistration or registration failure is recorded as broken, never silently replaced by another transport. Either shows "Sign-in requests paused" with Reconnect at the top of Vault: one `VaultUnlockPrompt.showForSignature` on `DeviceSigningKey` signs `kyidentity-push-token-v2|{origin}|{deviceId}|{issuedAtMs}|{transport}|{sha256hex(pushToken)}|{p256dh}|{auth}` (empty keys only for a keyless FCM credential; a field containing `|` is refused) and `PushRefreshClient` PUTs `{pushToken, pushTransport, pushP256dh, pushAuth, issuedAt, signature}` to `/api/notifications/native/devices/{deviceId}/push-token` (keys omitted only when keyless). An FCM refresh uses the pairing's keys, or creates them for a pairing made before KyAuth sent any (`fcmKeysForRefresh`). That is how a keyless pairing upgrades to sealed pushes: on its next Reconnect, after a token rotation or a switch back to Firebase. Nothing forces that refresh, so a keyless pairing stays plaintext until then. The prefix is a wire contract with KyIdentity; golden vectors are in `PushRefreshClientTest`.
- Push MFA receives KyIdentity challenges as a flat JSON object of strings, RFC 8291-decrypted, over UnifiedPush (decrypted by the connector) or over FCM. On FCM, KyIdentity sends `data` = `{type, kyauth}`, where `kyauth` is one base64url aes128gcm record that `WebPush.decrypt` opens with a pairing's `fcm_keys`; it goes to the pairing whose keys open it (AES-GCM authenticates, so no other pairing's can), and only the decrypted fields are used. An FCM message without `kyauth` is a plaintext challenge: `IncomingPush.fcmRoute` gives it only to the pairing its `deviceId` names, and only while that pairing's registered credential has no keys (`PushStore.acceptsPlaintextFcm`, a pairing made before KyAuth sent keys and not yet refreshed). A UnifiedPush message goes to the pairing its connector instance names. Each pairing has one stored request (`MfaPushChallengeStore`, `challenge/{id}`); a request carries its `pairingId` and is answered only with that pairing's key and to that pairing's server. Once KyIdentity has acknowledged keys, a plaintext push could only come from the relay or Firebase, and is refused. An undecrypted, refused or non-string message is dropped. Both services hand data only to `IncomingPush`, which parses, saves and notifies (`PushServiceSourceRuleTest` keeps parsing out of services). The notification opens KyAuth on the request card: at the top of Vault when unlocked, alone on the lock screen when locked. Answering takes exactly one prompt, the per-use `DeviceSigningKey` signature; a pending request suppresses the automatic vault-unlock prompt and never needs the vault key. Approve refuses anything but two digits before prompting, since a wrong number is a denial at the server. A response is only ever sent to the current pairing's server; a `serverUrl` in the push payload is ignored, a pairing change (pair, re-pair, unpair) clears the stored request, and a request no longer stored (answered by another activity instance) is dropped without a prompt. A successful answer clears the stored request before touching the UI, and only if it is still the same request. A push must name this device and account and carry `purpose` (`login`|`step_up`) and `expiresAtEpochMs` (in the future, at most 10 minutes ahead), else it is refused, never clamped; the card shows the purpose. The card (`RequestCardText`) shows "Account: <username>" (the sealed push's `username`, else the one saved at pairing, else no line: the phone's name is never shown as the user), "Server: <host[:port]>", and "Expires in m:ss", which the 1 s ticker counts down to "Expired" and disables Approve (approve also refuses an expired request). KyIdentity sends `username` sealed only, so `IncomingPush.fcmData` drops `username`/`user` from a plaintext push. The signed message prefix `kyidentity-push-v2` is a wire contract that must equal what `kyidentity-server` `internal/mfa` `PushResponseMessage` builds; it binds origin, user, device, challenge, purpose and expiry; deny signs empty digits. Digits must be two-digit and decoys are capped at 3.
- An MFA response must carry an explicit decision. A 2xx with no `approved`/`success` field is a protocol error, not an approval.
- KyAuth offers no passkey, for KyIdentity or any other site, and is not a Credential Provider.
  KyIdentity's factors here are Push MFA and TOTP. This matches KyAuth-iOS and removes the API 34+
  Credential Provider surface; passwords and passkeys belong to Bitwarden against Vaultwarden
  (`docs/superpowers/specs/2026-10-06-vaultwarden-replaces-kypasswords.md`). Trade-off: KyIdentity
  loses KyAuth's hardware-bound, phishing-resistant factor; users wanting one can register a
  passkey in another provider. Earlier builds held one: `RemovedPasskey.delete` runs on every
  `MainActivity` start and deletes its Keystore aliases and prefs files; `SecurityWipe` covers
  the same names.
- Foreground idle locking defaults to five minutes, configurable to 1/5/15/30/60 minutes in
  Settings. It uses elapsed realtime, includes dialog activity, and checks expiry before accepting
  new input. Background locking remains immediate. Lock generations reject stale asynchronous
  unlock/reveal results; only the UI thread installs loaded entry lists.
- KyAuth is the Android account authenticator for `org.kysecurity.identity` (`signon/`). There is one
  account per pairing that has KyIdentity's `canSignOn` and a user id, named `user@host[:port]`
  (`KyIdentityAccount.name`: the username, else the user id, at the pairing's origin without its
  scheme). One pairing per server makes names unique, so `getAuthToken` finds the pairing by the
  account's name, never by its user data; an account no pairing names is refused and removed. The
  single-server account, named by the username alone, is replaced at the next sync. Consumers pick
  among accounts with the system chooser and check `server_url` against their relay's issuer. Its user data is `server_url`, `user_id`,
  `device_id`, never a secret. `customTokens` is on: AccountManager still adds the caller UID
  to every `getAuthToken`, but skips its own grant check and token store, so the `TrustedConsumers` pin is the sole gate. No `KEY_CUSTOM_TOKEN_EXPIRY` is returned: the system caches nothing and every `getAuthToken`
  costs one biometric (the ID token's `jti` is single-use at the consumer).
- `TrustedConsumers` pins caller package plus signing-certificate SHA-256 and fails closed; a shared
  UID must be fully pinned, and a package with multiple signers (`hasMultipleSigners`) fails closed. The manifest `<queries>` lists every pinned package (SDK 30+ hides others from `getPackagesForUid`/`getPackageInfo`); a test keeps the two in step. Every certificate in `signingCertificateHistory` must be in the pin set
  (`containsAll`), so a key rotation needs the old and new digests pinned together before KyPost can
  sign on again. `authTokenType` is the consumer server's KyIdentity `client_id`.
- The consumer passes the relay URL its user typed in the `getAuthToken` options under
  `org.kysecurity.identity.origin` (the only source of the origin). `DeviceAssertion.relayOrigin`
  normalises it to `https://host[:port]` via `java.net.URI`: scheme `https`, non-empty host, no
  userinfo; host lowercased, port 443 dropped, path/query/fragment ignored. Anything else is refused
  with `ERROR_CODE_BAD_ARGUMENTS` before any prompt. Input over 256 characters or an explicit port
  outside 1..65535 is refused. The binding is per origin: two relays sharing host and port but with
  different paths are one trust domain. Relay names must be ASCII/punycode.
  `decideSignOn` checks in order: caller pin, client id, origin, cnf, pairing. The assertion carries it as
  the `origin` claim; KyIdentity checks it against the client's registered redirect-URI origins, so
  a pinned consumer cannot obtain a token for another relay's `client_id`.
- The consumer may pass `org.kysecurity.identity.cnf`: base64url (no padding) SHA-256 of the SPKI DER
  of an ephemeral P-256 key it holds, exactly `^[A-Za-z0-9_-]{43}$`. A present but malformed String is refused with `ERROR_CODE_BAD_ARGUMENTS` ("Invalid key binding") after the origin
  check and before any prompt; absent (or a non-String, which `getString` reads as absent) stays absent; the relay enforces. It travels inside the `PendingSignOn` handoff, never
  as an intent extra. The assertion then carries `"cnf": {"spki#S256": thumb}`; KyIdentity copies it into
  the ID token and KyPost-Server requires proof of that key, so a token read off the wire is useless
  without the consumer's key. Wire contract: `signon-binding` v1 (KyIdentity, KyAuth, KyPost apps, KyPost-Server).
- `SignOnActivity` is exported because AccountManager starts it from the requesting app's process.
  `getAuthToken` verifies the caller, then puts only the authenticator response and a single-use 120 s
  `PendingSignOn` nonce in the intent; no caller-describing extras exist. The activity takes the nonce
  once and, without one, answers the response with `ERROR_CODE_CANCELED` ("Sign-in request expired") and finishes with no UI, re-reads the pairing the request was decided for (by pairing id), shows "<app> at <relay host[:port]> wants to sign in as <user> at <KyIdentity host>.", takes one
  biometric through `VaultUnlockPrompt.showForSignature` on `DeviceSigningKey` (no vault key, so it
  works while locked), signs an RFC 7523 assertion (`DeviceAssertion`, `aud` is the trimmed
  `server_url` + `/oauth/token`; 8 claims including `origin`, 9 with `cnf`), redeems it (`TokenClient`) and returns the ID token once.
- KyIdentity side (shipped): the grant needs both `canSignOn` and MFA-approver on the device; an admin
  MFA reset ends sign-on; `device_signon_disabled` and `signon_not_permitted` (policy refuses: organisation MFA on an unattested device, app factor
  or fresh-password policy, or no app access) are returned only after the signature verifies. KyIdentity decides on every
  request: the local `canSignOn` is the value captured at pairing and is never cleared by a server
  refusal; the caller gets the message telling the user to turn sign-in on at the KyIdentity devices page, or for
  `signon_not_permitted` "This account cannot sign in to apps from this phone right now. Use web sign-in." The server accepts assertions up to 300 s
  old; KyAuth's window is 120 s.
- Settings shows the sign-on state and a "Restore system account" action when the account is missing;
  `KyIdentityAccount.sync` returns false if the system refused to add it and Settings says so.
- `addAccount` serves only system Settings (`Process.SYSTEM_UID`) and pinned consumers
  (`mayAddAccount`); its result names the account, which only they may see. It hands
  `MainActivity` a `PendingAddAccount` nonce, never the response itself, so a forged launch's
  response extra is ignored. Pairing success, or an existing pairing, completes it with the
  account. The response is kept in a ViewModel across rotation (the nonce is single-use), and
  when the activity finishes for good its `onCleared` answers `ERROR_CODE_CANCELED` if still pending.

## UI contract

- Use the `KyAuth` name in user-visible text.
- Use the KyPost mail stamp with the KyAuth wordmark in the header and lock screen; keep the KyAuth launcher icon.
- Use the three-part bottom pill: Vault (shield), Lock (padlock), Settings (sliders), each an outline icon over its label.
- The Vault screen shows a pending Push MFA request at its top (the lock screen shows it alone while locked): the one that expires first, of any pairing, answered by its own pairing; a "Sign-in requests paused" banner per pairing that needs Reconnect, naming its server when there are several; then the TOTP list with a + icon to scan QR or add accounts manually with optional Website and Notes fields.
- Use the six ky-ui theme pairs from `ThemeManager` (Busnes, Matter, Ocean, Forest, Ky, Nord) with a Light or dark choice of System default, Light or Dark. The default is Busnes following the system. A pre-pairs saved name migrates once (`Themes.migrate`): a surviving half selects its pair with that half forced; a removed palette resets to Busnes following the system. Status colours (danger, warning, success and their soft tints) are separate from the accent; a status always shows its word with a dot (`statusMessage`), never colour alone. `ThemesTest` ports ky-ui's `check-status-colours.mjs` gate.
- Use rounded, flat buttons. Do not add elevation shadows to custom controls.

## Project layout

- `app/src/main/java/org/kysecurity/authenticator/MainActivity.kt`: app UI and workflows.
- `pairing/`: QR parsing, endpoint validation, pairing network client, `PairingProof`, device key, `AttestationChallenge`, the pairing store (plain app-private prefs), `PushCredential`, `PushKeys` (FCM RFC 8291 keys), `PushStore`, `PushRefreshClient`, and `UnifiedPushRegistrar`.
- Per-channel seams with one implementation in `src/gms` (`play`) and one in `src/fdroid` (`github`, `fdroid`): `ChannelPush` (FCM credential; non-Play fails) only. The shared `ChannelQrScanner` is created in `onCreate`. A scan carries a `ScanPurpose` (pairing or TOTP); zxing keeps it in saved state so a result returning to a recreated activity still routes. `MainActivity.onQrScanned` only stashes a result until the activity is resumed: a TOTP entry goes to `pendingTotpEntry` for `loadTotpEntries`, never into the unloaded list, which a save would write over the vault.
- `mfa/`: push challenge model, `IncomingPush` (the one receive path and its notifications), `WebPush` (RFC 8291 decryption of sealed FCM pushes, pinned to RFC 8291 appendix A and to KyIdentity's sealed relay output in `WebPushTest`), the UnifiedPush service, signed payload, and response client. The FCM service is in `src/gms`.
- `security/`: lock state, PIN policy, `VaultKek` authentication-bound key wrapping, `PushKeyWrap` (FCM push keys at rest), `VaultUnlockPrompt`, atomic file writes, `RemovedPasskey` (deletes the removed passkey's keys and prefs), and local wipe (clears live prefs files `pairing_store` and `app_lock` in place—never `deleteSharedPreferences`, which evicts Android's prefs cache and splits live holders from fresh readers in the same process—deletes retired legacy prefs files including the removed passkey's, and deletes the androidx master key and app Keystore aliases; `clearPush`, also run by Unpair, unregisters UnifiedPush through the connector, which deletes the instance's registration and WebPush keys and its distributor, clears the live `push` and `mfa_push_challenge` prefs in place so open windows and holders keep sharing the same cached instance, and cancels notifications. Never delete the `unifiedpush-connector` database by file: the connector keeps it open as a process-wide singleton, so later registrations would write to the unlinked file and lose their keys at the next start).
- `totp/`: TOTP parsing, generation, and `TotpVault` persistence.
- `signon/`: `DeviceAssertion` (assertion builder), `TrustedConsumers` (caller pins),
  `KyIdentityAccount` (system account lifecycle), `KyIdentityAuthenticator` + service,
  `PendingSignOn`/`PendingAddAccount` (nonce handoffs), `SignOnActivity`, `TokenClient`.
- `ThemeManager.kt`: the six ky-ui theme pairs, status colours, and the local pair and mode preference.
- `UiComponents.kt`: reusable programmatic view styling and controls.
- `AboutDialog.kt`: MIT About dialog with the privacy policy link.
- `pairing/ServerTls.kt`: per-connection TLS key policy; preserve the default platform trust context and hostname verification before checking the evaluated chain, including its anchor. `docs/native-tls-evidence.md` owns scoped native observations and source links.
- `scripts/tls-fixtures/`: owned loopback TLS peers, host calibration and public debug trust resources; its child AGENTS owns fixture contracts.

## Work guidance

- Every QR entry point shows the shared QR camera notice before launching ZXing,
  including when permission is already granted. Only Continue may open the scanner.
  Cancel and Back leave the camera closed. Keep manual entry independent of camera access.

- Use the smallest correct change.
- Reuse native Android APIs and existing project code before adding dependencies.
- Fix shared root causes, not one call site.
- Keep security checks fail-closed.
- Add a focused test for non-trivial logic.
- Update this file when a durable product contract, workflow, or file boundary changes.
- Update `docs/ASSURANCE-CASE.md` in the same change when a trust boundary or security requirement moves.

## Verification

- Merge gate `verify` requires every application CI job in `.github/workflows/android.yml` to succeed on pull requests and merge-queue candidates.

Run unit tests, lint, the debug build, and compile device tests:

```bash
./gradlew testKrotriPlayDebugUnitTest testKrotriGithubDebugUnitTest testKrotriFdroidDebugUnitTest testKyGithubDebugUnitTest testKyFdroidDebugUnitTest \
  lintKrotriPlayDebug lintKrotriGithubDebug lintKrotriFdroidDebug lintKyGithubDebug lintKyFdroidDebug \
  assembleKrotriPlayDebug assembleKrotriGithubDebug assembleKrotriFdroidDebug assembleKyGithubDebug assembleKyFdroidDebug \
  bundleKrotriPlayRelease assembleKrotriPlayRelease assembleKrotriGithubRelease assembleKrotriFdroidRelease assembleKyGithubRelease assembleKyFdroidRelease \
  compileKrotriPlayDebugAndroidTestSources compileKyGithubDebugAndroidTestSources compileKyFdroidDebugAndroidTestSources
for cfg in krotriGithubReleaseRuntimeClasspath krotriFdroidReleaseRuntimeClasspath kyGithubReleaseRuntimeClasspath kyFdroidReleaseRuntimeClasspath; do
  ./gradlew -q :app:dependencies --configuration "$cfg" | grep -E 'com\.google\.(firebase|android\.gms|mlkit)'  # must print nothing
done
```

Unit tests run on the JUnit Platform (JUnit 4 tests through the vintage engine) for
`TotpUriParserFuzzTest`, a Jazzer `@FuzzTest` over the `otpauth://` QR parser. It is Java because
OpenSSF Scorecard detects Jazzer only in `.java` files. A normal run replays its seeds in
`app/src/test/resources/org/kysecurity/authenticator/totp/TotpUriParserFuzzTestInputs/parse/`.
Fuzz for 60 s with `JAZZER_FUZZ=1 ./gradlew testKrotriPlayDebugUnitTest --tests '*TotpUriParserFuzzTest*' --rerun`;
a finding lands in that directory as `crash-*`: rename it for what it is and keep it as a seed.

Native TLS instrumentation uses explicitly generated `tlsFixtureDir` debug resources
and the `tlsFixtureControl` instrumentation argument. The normal Android trust
manager evaluates the fixture anchors; trust/hostname checks stay enabled.
Never include fixture anchors in release sources. The native RSA-2047 regression
must fail if any application data reaches that peer; RSA-2048/P-256 controls
must remain usable. Run the fixture host race suite before native measurements.

Release APKs are unsigned unless the `KYAUTH_*` signing material is set. Device tests: `scripts/test-android.sh emulator-NNNN KrotriPlay` (or `KrotriGithub`/`KrotriFdroid`/`KyGithub`/`KyFdroid`).
The wrapper runs the complete connected suite with calibrated loopback peers,
public debug anchors and counters; it removes only its own adb reverse ports.
CI runs `KrotriPlay` and `KyFdroid` after host calibration. Each fixture bundle retains its
own variant's XML (freshness checked), counters, cleared-run logcat and gate verdict;
all four TLS methods and the successful RSA-2048 direct-trust control are required.
An aborted/incomplete bundle never establishes a pass. Gate negative controls:
`python3 scripts/test-native-tls-gate.py`.

`SharedLockTest` waits for the first window to stop and the second to resume before
faking unlock; its initial-content and cross-window lock assertions stay intact.

UI tests using `ShowOverKeyguard` wake and dismiss the unsecured keyguard before
each test, with a bounded wait for dismissal; secure devices keep their credential
and skip dismissal. Clipboard
assertions require real window focus and read the actual clipboard. Countdown
assertions use activity state without requiring clipboard access. A local
SystemUI failure does not establish the cause of a hosted focus failure; timeout
diagnostics record the current focus owner.

## Outstanding security work

Recorded so it is not mistaken for done:

- **PIN pairing is trust on first use.** QR/token pairing is proof-bound (pairing proof v1): the token never crosses the wire and the reply is MAC-verified, so the same attacker cannot read the token, alter the request, or forge `deviceId`, `device.userId`, `canSignOn` or `attestedLevel`; it can still block a pairing. PIN pairing sends the 6-digit PIN in the body (a MAC under it would be brute-forced offline), so that attacker present during the 90 s window can spend it, enrol its own key and forge the reply fields. Only an out-of-band check (a key fingerprint shown on both sides) would close it.
- **Push keys cross the same channel.** Registration and refresh send the UnifiedPush endpoint and RFC 8291 keys. With them a UnifiedPush endpoint accepts a forged sealed request from anyone; it can show attacker text but cannot change what is signed, so an approval still needs a real challenge, its purpose and expiry. FCM needs Firebase server credentials as well.

- **Device key attestation positive path unverified.** Emulators ship software KeyMint, so `DeviceSigningKeyAttestationTest` only proves a chain exists and attests the pairing challenge; the server grades it `none`. No real-hardware pairing has been observed. A physical phone paired against a KyIdentity with the attestation verifier is what proves `tee`/`strongbox`. It generates keys under test pairing ids only, so a paired device's keys are untouched.
- **Device verification.** Emulator tests cover secure-lock-backed `VaultKek` creation and backup
  flags. Full biometric prompts, including the per-use `VaultUnlockPrompt.showForSignature`, still
  require manual device verification; none of these are currently automated here.
- **Consumer pins.** `TrustedConsumers.PINS` holds `org.kysecurity.mail` and
  `org.kysecurity.mail.fdroid`, both pinned to the Play App Signing certificate: F-Droid builds KyPost
  reproducibly and ships the developer-signed APK. The GitHub flavor `org.kysecurity.mail.github` is
  unpinned until its upload-key digest is supplied, and fails closed. Every certificate in a
  package's signing history must be pinned, so a key rotation needs old and new digests pinned
  together. Debug builds also accept `kyauthDebugConsumerCert`.
- **Late sign-on launch.** A `SignOnActivity` launch more than 120 s after its nonce was issued (or a
  replay) shows no UI and returns `ERROR_CODE_CANCELED` to the caller.
- **Sign-on device verification.** Unverified until observed on hardware: the full prompt; cancelling
  the biometric returns `ERROR_CODE_CANCELED` without a network call; account visibility for a
  consumer installed after the account was created; Settings -> Accounts removal followed by
  "Restore system account"; `getAuthToken` from KyPost launching the exported activity from KyPost's
  process; rotating the device mid-prompt keeps the prompt; a launch after the 120 s nonce expiry
  returns CANCELED to the caller; rotating the device during pairing keeps the addAccount request alive. Do not claim these until observed.
- **Sealed FCM unverified on a device.** Nothing has run on a phone with real Firebase: pairing with keys, `onMessageReceived` opening `kyauth` (unit-tested only, against RFC 8291 appendix A and KyIdentity's pinned relay output), the Keystore `PushKeyWrap` key in the FCM service while the phone is locked, and the keyless-pairing upgrade on Reconnect. `PushStoreTest` (instrumented) covers storage and the upgrade, and has not been run.
- **Keyless FCM pairings stay plaintext.** A pairing made before this change sends no keys, so KyIdentity still sends it `challengeId`, `deviceId`, `deviceUserId`, `purpose` and expiry through the relay and Google, until its next Reconnect (token rotation or transport switch) or a re-pair. Nothing prompts that refresh: doing so needs a biometric prompt, and the "paused" banner would be untrue.
- **UnifiedPush and flavors unverified on a device.** Nothing here has run on a phone: distributor selection, endpoint delivery, decryption, the Reconnect banner and refresh PUT against KyIdentity, the ZXing scanner and CAMERA prompt across channels, and unregister-before-delete on unpair/wipe. The refresh path is unit-tested only against golden vectors, not a live server. A distributor's late `onUnregistered` after unpair can record a broken reason in the fresh `push` prefs; the next pairing then re-registers.

## Child DOX Index

- `docs/AGENTS.md` — mdBook manual, chapter ownership and documentation checks.

- `scripts/tls-fixtures/` — native TLS peers, public debug resources and host calibration.

## Product icon

Use the Krotri Rookery mark (crow in a tree) on the right of the Play feature graphic. Keep the Auth shield beside the wordmark.

App/launcher assets use the Busnes.app-site Systems stamp family. Regenerate platform sizes from the matching master in `../Busnes.app-site`; preserve resource names and adaptive foreground safe margins. Header and lock-screen artwork use `icons/kypost.png` as `kypost_hero`; launcher assets remain KyAuth.

## Release notes

- `CHANGELOG.md` owns pending application release notes and upgrade impact. A version bump alone does not publish a release.
- `release.yml` attaches verified assets to an existing release without changing its notes or
  draft status; asset collisions fail without overwriting. A new release stays published.
  Verified distribution files are retained as `release-assets` for seven days before publication.
- For each version code, add separate English notes (1–500 characters) under
  `store/play/en-US/changelogs/` for Krotri Auth and `fastlane/metadata/android/en-US/changelogs/`
  for KyAuth. Name each file `<versionCode>.txt`. Only the Krotri notes go to Play.
- Android CI runs `python3 scripts/release-notes.py` and `python3 scripts/test-release-publication.py`
  before Gradle to check both listings, Play staging and GitHub publication behavior.
