# Krotri Auth as an On-Device Passkey Provider

**Status:** Draft for council and owner review (2026-12-15). Design only; this PR changes no code.
**Request (owner, 15 Dec 2026, KyIdentity #436 Q4):** The owner did not accept the recommendation to rely on synced passkeys. The worry is lockout: Krotri Vault unlocks with the suite keyring, and the keyring needs a Krotri sign-in. A user whose only Krotri passkey is in Krotri Vault therefore cannot sign in on a new phone. The owner's decision: **build Krotri Auth as an on-device passkey provider before launch, and make it the recommended passkey for Krotri.**
**Fixed constraints:**
- Krotri Auth stays optional (owner, 4 Dec 2026): it is recommended, never required.
- Krotri Auth never holds the Suite Root Key (SRK) or any app E2EE key (KyIdentity `docs/KEYRING.md`).
- Nothing in this design may let a lost phone, a locked Krotri Vault or a forgotten keyring leave the user with no way to sign in.

**Audited baselines (verified 2026-12-15):**

| Component | Repo | Ref | Commit |
|---|---|---|---|
| Krotri Auth Android | `Busnes-app/KyAuth-android` | `origin/main` | `38b4dd0` |
| KyIdentity | `Busnes-app/KyIdentity-server` | `origin/master` | `76817b8f` |
| Krotri Vault web/extension | `Busnes-app/KyVault-web` | `origin/main` | `94d3bdb` |
| Krotri Vault Android | `Busnes-app/KyVault-for-Android` | `main` | initial commit only (no app code) |

Paths below are relative to each repository root. `A/` is `app/src/main/java/org/kysecurity/authenticator/`. Anything not observed in these checkouts or on hardware is marked **unverified**.

Companion spec: KyIdentity #436, `docs/superpowers/specs/2026-12-11-fast-mobile-signin-design.md`, which owns passkey-first re-sign-in and the hosted passkey policy (§9.2 there).

---

## 1. Summary

Krotri Auth becomes an Android Credential Manager credential provider for one thing only: **the user's Krotri sign-in passkey for the KyIdentity it is paired with.** It creates the passkey in StrongBox (TEE where StrongBox is unavailable), asks for a fingerprint, face or screen lock on every use, and never syncs or backs it up. KyIdentity recognises the passkey as Krotri Auth's from a hardware attestation chain plus a link signature. It labels the passkey and recommends it, but never requires it.

What the user sees on an Android 14+ phone:
1. After signing in once with a password and second factor, Krotri offers "Save a passkey". Copy recommends Krotri Auth.
2. Android's passkey sheet lists Krotri Auth. The user picks it and touches the sensor.
3. Every later Krotri sign-in on that phone, including the 30-day re-sign-in in #436, is one sheet and one touch.

On Android 12–13, Krotri Auth cannot be a passkey provider (§3). Push approval and TOTP keep working as today.

---

## 2. Existing Foundation (Code Facts)

| Fact | Where |
|---|---|
| One applicationId `org.kysecurity.authenticator` for every variant; KyIdentity pins attestation to it | `app/build.gradle.kts:131-133`, KyIdentity `cmd/kyidentity/main.go:299` |
| Flavour dimensions `brand` (`krotri` default, `ky`) × `channel` (`play` default, `github`, `fdroid`); `ky`+`play` disabled; only `play` carries FCM | `app/build.gradle.kts:135-160`, `:208-216` |
| `minSdk 31`, `targetSdk 36`, `compileSdk 37` | `app/build.gradle.kts:101-106` |
| Krotri brand builds pin `IDENTITY_SERVER = https://id.krotri.app`; Ky builds leave it empty (manual server) | `app/build.gradle.kts:89`; staging debug override `:218-227` |
| Device signing key: P-256 in AndroidKeyStore, StrongBox then TEE, **plain key if the device cannot attest**, per-use auth (`timeout 0`, strong biometric or device credential) | `A/pairing/DeviceSigningKey.kt:89-149` |
| Per-use signature prompt that never touches the vault key | `A/security/VaultUnlockPrompt.kt:61-102` |
| Caller pinning by package and full signing-certificate history; multiple signers fail closed | `A/signon/TrustedConsumers.kt:43-66` |
| RFC 7523 device assertion with `origin` and optional `cnf` claims | `A/signon/DeviceAssertion.kt:36-58` |
| Pairing record: `serverUrl`, `deviceId`, `canSignOn`, per-server pairing id | `A/pairing/PairingStore.kt:10-29`, `:41-63` |
| Store-review pairing code | `A/pairing/ReviewPairing.kt:11-66` |
| Backup disabled; data-extraction rules present | `app/src/main/AndroidManifest.xml:17-19` |
| Local wipe sweeps every Keystore alias starting `kyauth`, `kysignon` or `kyidentity` | `A/security/SecurityWipe.kt:108-113` |
| The removed passkey's exact aliases and prefs are deleted on every start | `A/security/RemovedPasskey.kt:12-24`, called at `A/MainActivity.kt:252` |
| Prior art: a secure-element KyIdentity passkey provider existed and was removed on 11 Oct 2026 when Vaultwarden replaced KyPasswords | design `docs/superpowers/specs/2026-09-02-signon-passkey-secure-element-design.md`; removal commit `df9cdf2`; reason `docs/superpowers/specs/2026-10-06-vaultwarden-replaces-kypasswords.md`; product contract `AGENTS.md` ("KyAuth offers no passkey") |

KyIdentity side:

| Fact | Where |
|---|---|
| Relying party requests `attestation: none`; statements are checked but never trusted | `internal/webauthn/webauthn.go:50-56`, `:83-84`; `web/src/webauthn.ts:59-61` |
| Algorithms offered: ML-DSA-65 first, then ES256 | `internal/webauthn/webauthn.go:40-45` |
| Sign-in passkeys request `userVerification: required`, `residentKey: required` | `web/src/webauthn.ts:62-64` |
| Counter regression refused unless the credential is backup-eligible | `internal/webauthn/webauthn.go:183` |
| `webauthn_credentials` stores SPKI, counter, name, `backup_eligible`, `backup_state`; **no AAGUID column** | `internal/store/store.go:395-408` |
| Android Key Attestation verifier pinned to `org.kysecurity.authenticator` and its signing digests | `internal/attest/verifier.go:14-20`, `cmd/kyidentity/main.go:299` |
| A fresh UV passkey assertion can start a password reset; push approval never can | `internal/api/recovery.go:388-391` |
| MFA recovery codes are separate from the keyring Emergency Kit (`KYR1`) | `docs/KEYRING.md:6-8` |

What we reuse from the removed provider (`df9cdf2^`): the provider service skeleton, the privileged-caller rule (only a privileged browser may supply `clientDataHash`), RP ID normalisation and the authenticator-data and COSE encoders. What we do **not** reuse: its Digital Asset Links path for native callers, its vault interaction, and its single-alias storage.

---

## 3. Platform Reach: Android 14+ Only

- `CredentialProviderService` is a framework API from Android 14 (API 34). The provider service and its activity are `@RequiresApi(34)`. The manifest entry is disabled below API 34 with a version-qualified boolean resource, so Android 12–13 never sees it.
- Android 12–13 (API 31–33), inside our `minSdk 31`: browsers on those versions send WebAuthn through Google Play services, which offers only Google Password Manager and security keys. **No third-party app can serve a passkey there.** Krotri Auth on 12–13:
  - keeps Push MFA, TOTP and sign-on exactly as today;
  - shows, in Settings, one plain line: "Passkeys in Krotri Auth need Android 14 or newer." It shows no setup button.
  - KyIdentity's offer copy does not mention Krotri Auth to a browser that reports Android below 14. The browser's user agent is a hint for copy only, never for policy.
- The user must turn Krotri Auth on under Android Settings › Passwords, passkeys & accounts. Krotri Auth opens that screen with the platform settings intent and checks whether it is on with `CredentialManager.isEnabledCredentialProviderService`. How many providers a given OEM build allows at once is **unverified** and goes on the device matrix (§11.3).
- Which browsers route WebAuthn to third-party providers is **unverified** beyond Chrome. Firefox and the other browsers on the Wave 3 Custom Tabs allow-list (KyIdentity `docs/superpowers/specs/2026-12-10-keyring-wave3-native-design.md` §2.2) are on the device matrix. A browser that does not route to providers still works with a password and second factor.

---

## 4. Scope: Krotri RP IDs Only (Recommended for Launch)

**Recommendation: Krotri Auth serves exactly one RP ID per pairing: the host of the paired KyIdentity.** It does not act as a general passkey manager.

- **Krotri brand:** `id.krotri.app` in production, and `id.staging.krotri.app` only in the `authStaging` debug build (`app/build.gradle.kts:218-227`).
- **Ky brand:** the host of the user's paired self-hosted KyIdentity (`PairedAccount.serverUrl`). Nothing else.
- **Routing predicate (single place):** `rpId == normalise(host(PairedAccount.serverUrl))`, exact match only. No parent or sibling domains. The removed provider used the same rule. With no pairing, the provider returns an empty response for every request.
- **Why pairing is required (owner question AQ1):** pairing gives a locally held RP ID that a hostile site cannot choose. It also gives a `deviceId` to link the passkey to, and an unpair action that cleans up both sides.
- **Callers:** only privileged browsers on Krotri Auth's compiled-in browser allow-list, pinned by package and signing-certificate SHA-256, matching the Wave 3 Custom Tabs list. Krotri Auth reads the web origin through the Credential Manager calling-app API, with that allow-list as the privileged-browser list. The origin must equal `https://<rpId>` exactly.
  - **Native app callers** (an app asking for a passkey for `id.krotri.app` on its own behalf) **are refused at launch.** Every Krotri app reaches KyIdentity through a Custom Tab, so this costs nothing and removes the asset-links path entirely.
- **Other sites:** later, as a separate spec and council. Being a general passkey manager would put Krotri Auth in the business Krotri Vault already does, and would multiply its attack surface.

---

## 5. Key Custody

Each passkey is its own AndroidKeyStore key:

| Property | Value |
|---|---|
| Algorithm | P-256 ECDSA (`ES256`). KyIdentity already accepts ES256 (`internal/webauthn/webauthn.go:44`). ML-DSA-65 is not available in AndroidKeyStore; post-quantum passkeys are out of scope. |
| Backing | `setIsStrongBoxBacked(true)` first, then TEE. **No software fallback:** if neither succeeds, creation fails with "This phone can't keep a passkey in secure hardware." This deliberately differs from `DeviceSigningKey`'s plain-key fallback (`A/pairing/DeviceSigningKey.kt:103-106`). |
| User auth | `setUserAuthenticationRequired(true)`, `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG or AUTH_DEVICE_CREDENTIAL)`: one authentication per signature. |
| Locked device | `setUnlockedDeviceRequired(true)`. |
| Attestation | `setAttestationChallenge(SHA-256("kyauth-passkey-attest-v1|" + origin + "|" + deviceId + "|" + b64url(credentialId)))`; see §7. |
| Alias | `kyauth-passkey-v2-<pairingId>-<b64url(credentialId)>`. This starts with `kyauth`, so `SecurityWipe` sweeps it. It never equals a name in `RemovedPasskey.ALIASES`, which are deleted on every start. A unit test pins both properties. |
| Export | Never. Not exportable, not backed up (`allowBackup=false` and the extraction rules exclude the metadata store), not synced. |

**Metadata store:** `passkeys` app-private preferences. Per credential it holds `pairingId`, `rpId`, `credentialId`, `userHandle`, `userName`, `signCount`, `backing` (`strongbox`|`tee`) and `linked` (a boolean). None of these is secret. Unpair deletes that pairing's passkeys; wipe deletes all of them. Like the other live prefs files, the store is cleared in place, never with `deleteSharedPreferences` (`AGENTS.md`, `security/` layout entry).

**Authenticator data the provider emits:** `UP=1`, `UV=1`, `BE=0`, `BS=0`, `AT=1` on create. `signCount` starts at 1 and goes up by one per assertion, so KyIdentity's clone check (`internal/webauthn/webauthn.go:183`) applies. Every Krotri Auth credential is non-backup-eligible.

**AAGUID:** one fixed, newly generated AAGUID per brand (Krotri Auth, Ky Auth), recorded in this spec when implemented. It is self-asserted, so KyIdentity uses it **only for display**, never for trust (§7).

**Vault isolation:** no passkey path touches `VaultKek`, the TOTP vault key or any keyring material. Sign-in uses the signature prompt (`A/security/VaultUnlockPrompt.kt:61-102`), the same path push approval uses, so a locked or broken TOTP vault never blocks sign-in.

---

## 6. Flows

### 6.1 Create (enrolment)

Entry points:
- **KyIdentity's post-sign-in offer** (#436 §2.5), shown after a fresh password plus TOTP or push sign-in.
- **KyIdentity Settings › Account › Add passkey**, which keeps its existing step-up.
- **Krotri Auth Settings › "Set up Krotri passkey"**, which opens `https://<rpId>/#/settings/account` in an allow-listed Custom Tab. The user still signs in and steps up there. Krotri Auth itself never authorises an enrolment.

Ceremony:
1. KyIdentity calls `navigator.credentials.create` (`residentKey: required`, `userVerification: required`, `attestation: none`, `excludeCredentials` filled).
2. Android shows the provider sheet. Krotri Auth's create entry appears only if the predicate in §4 holds.
3. Krotri Auth checks for an existing passkey for the same `(pairingId, userHandle)`. It returns `InvalidStateError` for an excluded credential and never offers to replace silently.
4. Krotri Auth generates the key with the attestation challenge, then shows one BiometricPrompt over a `Signature` for the new key. That single authenticated signature signs the **link message** (§7.2), which also proves the key is usable. One touch for the whole enrolment.
5. Krotri Auth returns the WebAuthn create response. The browser sends it to KyIdentity, which verifies it as today.
6. Krotri Auth saves the metadata only after the response is built. A cancelled or failed create leaves no key and no record.
7. Krotri Auth then posts the link (§7.2) directly to the paired KyIdentity over `ServerTls`. If the post fails, it retries on the next app open; the passkey works while unlinked. Linking only adds a label.

### 6.2 Get (sign-in, step-up, 30-day re-sign-in)

1. `onBeginGetCredential` checks caller, origin and RP ID, then lists the matching passkeys. It may do this **while Krotri Auth's app lock is on**: listing reads only the metadata. The old design recorded the same trade-off; the exposure is limited to an allow-listed browser on the paired RP ID.
2. Choosing the entry opens Krotri Auth's activity, which shows BiometricPrompt over the passkey's `Signature`, signs `authenticatorData || clientDataHash`, increments `signCount` and returns the assertion with `userHandle`.
3. For a browser caller, the browser builds `clientDataJSON`. Krotri Auth signs the browser-supplied `clientDataHash` only because the caller is privileged (the rule kept from the removed provider).

### 6.3 Remove

- **In Krotri Auth:** Settings › Krotri passkey › Remove deletes the key and record locally. It then tells the user to remove the passkey in Krotri account settings as well. Krotri Auth cannot delete a server credential without a step-up, and must not gain that power.
- **In KyIdentity:** deleting the passkey runs the existing deletion and #436's revocation cascade. On its next get request, Krotri Auth finds that the server no longer lists the credential (unknown-credential response), marks it orphaned and offers to remove it.
- **Unpair:** deletes the pairing's passkeys locally. Server side, see AQ4.

---

## 7. How KyIdentity Recognises and Recommends Krotri Auth Passkeys

### 7.1 Why not the AAGUID or a browser attestation

- With `attestation: none`, the AAGUID is self-asserted and unauthenticated. Any provider can claim Krotri Auth's AAGUID. Whether each browser keeps or zeroes the AAGUID under `none` is **unverified**.
- Asking for `attestation: direct` would mean a browser consent prompt on some platforms. It would also depend on each browser passing a provider's `android-key` statement through, which is **unverified**. We keep `none` (§12, alternative B).

### 7.2 Link proof (recommended)

After a create, Krotri Auth sends KyIdentity:
- `credentialId` and `deviceId`;
- the passkey key's **Android Key Attestation chain**, whose challenge is `SHA-256("kyauth-passkey-attest-v1|" + origin + "|" + deviceId + "|" + b64url(credentialId))`;
- a signature from the passkey key over `kyauth-passkey-link-v1\n{origin}\n{deviceId}\n{b64url(credentialId)}`.

KyIdentity accepts the link only if all of these hold:
1. The chain verifies with the existing verifier (`internal/attest`), pinned to `org.kysecurity.authenticator` and its signing digests, at `tee` or `strongbox`. Current revocation status applies.
2. The attested challenge matches this origin, device and credential.
3. The leaf public key equals the SPKI stored for `credentialId`.
4. The signature verifies under that SPKI.
5. `credentialId` belongs to the same user as `deviceId`, which is an active pairing.

On success, KyIdentity records `provider = 'krotri-auth'`, the attested `backing`, and `native_device_id` on that credential.

The link grants nothing. It cannot create, enable or extend a credential, and it never changes sign-in, step-up or recovery decisions. That is why it needs no session. It is rate-limited per IP and per device, idempotent, and refused for a credential that is already linked to a different device. A forged or replayed link can at most re-apply a true label.

### 7.3 What KyIdentity does with the label

- **Passkey list:** "Krotri Auth · <device name> · secure hardware (StrongBox|TEE) · this phone only". Unlinked passkeys show a provider name from the AAGUID when it is known, else "Passkey".
- **Recommendation:** the offer and Settings copy say "Recommended: save it in Krotri Auth" on Android 14+. If the account has no Krotri Auth passkey and Krotri Auth is paired, Settings shows a "Set up in Krotri Auth" row.
- **Never required:** no policy, gate or admission check reads `provider`. Accounts without Krotri Auth keep every other passkey type, password plus second factor, and push approval. A test pins this (§11.2).
- **Anti-lockout accounting:** #436 §9.2 counts linked Krotri Auth passkeys as independent of the keyring (§8).

### 7.4 Schema (KyIdentity, next migration)

`webauthn_credentials` gains `aaguid TEXT NOT NULL DEFAULT ''` (display only), `provider TEXT NOT NULL DEFAULT ''`, `provider_backing TEXT NOT NULL DEFAULT ''` and `native_device_id TEXT` (nullable). Both SQLite and PostgreSQL. Restore keeps them. Self-hosted behaviour is unchanged unless AQ5 says otherwise.

---

## 8. Recovery When the Phone Is Lost (No New Lockout)

The owner's Q4 concern is a circular dependency: Krotri Vault needs the keyring, the keyring needs sign-in, and sign-in needs the passkey in Krotri Vault. Krotri Auth avoids that circle:

1. **No dependency on the keyring or Krotri Vault.** The passkey key is unlocked by the phone's own biometric or screen lock. Krotri Auth holds no keyring key (§5).
2. **Losing the phone loses the passkey, and possibly every factor on it.** Krotri Auth often also holds the user's push approval and TOTP. Ways back in, none needing the lost phone:
   - another enrolled passkey (another phone, a security key, a platform passkey);
   - password plus a second factor not on the lost phone;
   - password plus an **MFA recovery code**, which gives a recovery grant that allows only enrolling a replacement factor (existing KyIdentity rule);
   - a verified recovery contact, which resets the password but keeps second factors (#347). On its own it does **not** replace a lost factor;
   - an administrator MFA reset for organisation members.
   The keyring Emergency Kit (`KYR1`) restores E2EE data after sign-in. It is not a sign-in method (`docs/KEYRING.md:6-8`).
3. **New gate (owner question AQ2):** a Krotri Auth passkey enrolment completes only if the account has an unused set of MFA recovery codes, or another factor that is not on this phone. If neither exists, the offer first shows new recovery codes and asks the user to confirm they saved them. This closes the "everything on one phone, no codes" case.
4. **Krotri Auth never deletes the user's server credential.** Removal is always a user or administrator action with consequence copy, so a factor cannot disappear by surprise.

---

## 9. Interaction with Push MFA and Sign-On

- **Separate credentials, separate keys.** Push approval uses the device signing key (`A/pairing/DeviceSigningKey.kt`). The passkey uses its own key per credential. One cannot be used as the other.
- **Factor accounting:** a UV passkey sign-in is both factors under KyIdentity #425 (#436 §2.2). Push approval stays a second factor after a password. A user with both can sign in either way.
- **Push requests while signing in with a passkey:** none. The passkey path never raises a push.
- **AccountManager sign-on** (`A/signon/`, Mail via `TrustedConsumers`) is unchanged. It keeps its device assertion and its own `acr`. The post-launch broker in #436 §8 stays a separate spec.
- **Password reset:** KyIdentity lets a fresh UV passkey assertion start a reset, and never lets push approval do so (`internal/api/recovery.go:388-391`). A Krotri Auth passkey is a UV passkey, so it would qualify (owner question AQ3).
- **Demo mode** (`DemoMode`, Play review): the provider returns empty responses and the passkey rows are hidden. Reviewers pair with the review code (`A/pairing/ReviewPairing.kt`) to see the real flow against the review server.

---

## 10. Distribution

### 10.1 Play (Krotri brand, `krotriPlay`)

- The manifest declares the provider service with `android.permission.BIND_CREDENTIAL_PROVIDER_SERVICE`, the `android.service.credentials.CredentialProviderService` intent filter, and the `android.credentials.provider` metadata XML (passkey capability only; no password or other types).
- **Play Console:** no credential-provider declaration form is known as of this spec (**unverified**; check Policy › App content during submission). Update the Data safety form ("Passwords and other credentials": collected **no**, stored on device only) and the listing's description of passkeys.
- **Store review:** reviewers use the existing review code to pair with the review server. Reviewer notes explain how to turn on Krotri Auth under Passwords, passkeys & accounts and save a passkey on the review site. The review server needs passkey sign-in enabled for the reviewer account (KyIdentity review fixture).

### 10.2 GitHub and F-Droid (`github`, `fdroid`; both brands)

- The provider uses only AOSP framework APIs plus `androidx.credentials` (Apache-2.0, AOSP). **`androidx.credentials:credentials-play-services-auth` must not be added**: it is the Google Play services bridge for callers, and the provider does not need it. The existing CI check that the `fdroid` runtime classpath has no `com.google.android.gms`, `com.google.firebase` or `com.google.mlkit` stays and covers this.
- On de-Googled Android 14+ (for example GrapheneOS), the framework Credential Manager exists, but whether browsers there route WebAuthn to third-party providers is **unverified**. It goes on the device matrix.
- **Ky brand:** the provider serves the paired self-hosted KyIdentity's RP ID (§4). Without the link endpoint (AQ5), the passkey still works, but self-hosted KyIdentity labels it from the AAGUID only.

---

## 11. Threat Model and Test Plan

### 11.1 Threat model

| Threat | Mitigation |
|---|---|
| Phishing site asks for the Krotri passkey | The browser binds the origin; Krotri Auth also requires origin `https://<rpId>` and an RP ID equal to the paired host. A look-alike domain matches nothing. |
| Malicious app claims to be a browser and supplies a false origin or `clientDataHash` | Callers must be allow-listed browsers pinned by package and certificate. Native callers are refused at launch. |
| Malicious app calls the provider service directly | Only the system can bind it (`BIND_CREDENTIAL_PROVIDER_SERVICE`). The activity is not exported to other apps' intents. It runs only from a Credential Manager pending intent. |
| Thief has the phone but not the screen lock | Every signature needs strong biometric or device credential. The key also needs an unlocked device. |
| Thief has the phone and knows the screen lock | Same boundary as any platform passkey (#436 §9.1). Response: delete the passkey or unpair the device from another sign-in, or sign out everywhere. That cascades through #436 §4.5. |
| Malware extracts the key | The key is non-exportable in StrongBox/TEE. Malware with root on an unlocked phone can still request signatures while the user authenticates. This is out of scope, as for every Android authenticator. |
| Cloned or replayed credential | `BE=0` plus a strictly increasing counter means KyIdentity refuses regressions. A clone needs the hardware key. |
| Device without secure hardware | Creation fails closed. There is no software key. |
| Forged Krotri Auth label | Needs an attestation chain for `org.kysecurity.authenticator` under our signing digests, with a challenge bound to this credential and device, plus a signature from the credential key. |
| Label used for authority | No decision reads `provider`. A test pins this. |
| Locked app reveals that a passkey exists | Accepted. Only to an allow-listed browser on the paired RP ID. |
| Circular lockout | No keyring dependency; recovery codes gate; no automatic server deletion (§8). |
| Old aliases resurrected | New alias family. `RemovedPasskey` keeps deleting the old names. A test pins that they never collide. |

### 11.2 Automated tests

**Krotri Auth (JVM, `testPlayDebugUnitTest`/`testFdroidDebugUnitTest`):**
- RP ID predicate: paired host only; parent, sibling and unpaired hosts refused; Krotri staging only in the staging build.
- Caller and origin: allow-listed browser accepted; unlisted browser, wrong certificate, native caller and origin mismatch refused before any prompt.
- Encoders: authenticator data flags (`UP UV AT`, `BE=0 BS=0`), COSE ES256 key and `signCount` increments, checked against **golden vectors shared with KyIdentity's `internal/webauthn` tests**.
- Link message and attestation challenge golden vectors, shared with KyIdentity.
- Alias rules: prefix `kyauth`, never in `RemovedPasskey.ALIASES`.
- Demo mode returns empty responses.

**Krotri Auth (instrumented, `compilePlayDebugAndroidTestSources` plus device runs):**
- Key generation tries StrongBox, then TEE; refuses a software key; the key is not exportable; per-use authentication is required.
- Listing works with the app locked and never unwraps `VaultKek`.
- Wipe and unpair delete keys and records.

**KyIdentity (Go, SQLite and PostgreSQL):**
- `TestAuthPasskeyLinkAcceptsAttestedCredential`, plus refusals: wrong package, wrong digest, software level, challenge mismatch, SPKI mismatch, bad signature, other user's credential, inactive pairing, a credential linked to another device, and a revoked attestation status.
- `TestProviderLabelGrantsNoAuthority`: sign-in, step-up, recovery and #425 admission give identical results with and without `provider`.
- `TestAuthPasskeyEnrolmentNeedsRecoveryRoute` (if AQ2 is accepted).
- Migration idempotence and restore coverage for the new columns.

### 11.3 Device matrix (manual, recorded as evidence)

- **Moto G Play 2024** (Android 14, on Usagi): create, sign in, cancel, wrong account, excluded credential, provider turned off, app locked, airplane-mode link retry, unpair, wipe.
- **Browsers:** Chrome, Firefox and at least one other Wave 3 allow-listed browser. Record which ones route to Krotri Auth.
- **Android 12 and 13 emulators:** no provider entry; Settings shows the version line; push and TOTP unaffected.
- **A StrongBox phone and a TEE-only phone:** the backing label matches the attestation.
- **#436 30-day re-sign-in** using the Krotri Auth passkey from Chat's Custom Tab.

Nothing in §11.3 counts as proven until observed and recorded.

---

## 12. Alternatives Considered

- **A. Accept synced passkeys and rely on them** (#436 recommendation): rejected by the owner because of the circular lockout risk through Krotri Vault.
- **B. `attestation: direct` with an `android-key` statement in the create response:** rejected for launch. It means a browser consent prompt and depends on **unverified** pass-through by each browser. The link proof gives the same assurance without either.
- **C. Enrol from inside Krotri Auth over the pairing channel:** rejected. It would let Krotri Auth alone create a sign-in credential, and so a password-reset credential, without password step-up. That contradicts the #347 rule that Krotri Auth alone never resets a password.
- **D. General-purpose passkey manager:** deferred (§4).

---

## 13. Owner Questions

1. **AQ1: Require Krotri Auth to be paired before it can hold a Krotri passkey?**
   **Recommendation: yes.** Pairing fixes the RP ID locally, gives a device to link to, and gives a clean removal path. Unpaired Krotri Auth stays a TOTP app.
2. **AQ2: Before a Krotri Auth passkey enrolment completes, require unused MFA recovery codes or a factor that is not on this phone?**
   **Recommendation: yes.** Without it, a user whose push approval, TOTP and passkey are all on one phone, with no codes, is locked out when the phone is lost. That is the lockout the owner asked us to avoid.
3. **AQ3: May a Krotri Auth passkey start a forgotten-password reset, like any other UV passkey?**
   **Recommendation: yes.** It is a user-verified, hardware-bound passkey, at least as strong as a synced one. The 30 Nov rule ("KyAuth alone never resets a password") was about push approval, which stays excluded.
4. **AQ4: When the user unpairs Krotri Auth (on the phone or on the KyIdentity devices page), also delete that device's linked passkey on KyIdentity?**
   **Recommendation: yes, with consequence copy and the AQ2 check.** A passkey whose device is unpaired cannot be re-linked or labelled, and leaving it behind invites confusion. KyIdentity refuses the unpair-and-delete if it would leave the account with no sign-in route, and says why.
5. **AQ5: Ship the provider in Ky (self-hosted) builds, and offer the link endpoint in self-hosted KyIdentity?**
   **Recommendation: ship the provider in every flavour; at launch, offer the link and labels in hosted mode only.** Self-hosted KyIdentity stays unchanged (the #436 invariant), and its users still get a working device-bound passkey.
6. **AQ6: Launch scope: Krotri RP IDs only, no other sites?**
   **Recommendation: yes.** Other sites, if ever, follow in a separate spec and council.

---

## 14. Sizing

| # | Repo | Scope | Estimate |
|---|---|---|---|
| P1 | `KyAuth-android` | Provider service and activity (API 34+), browser allow-list and origin checks, per-credential Keystore keys with attestation, metadata store, encoders with shared vectors, link client with retry, Settings rows and the Android 12–13 line, demo-mode guard, wipe/unpair cleanup, manifest and resources, JVM and instrumented tests, `AGENTS.md` contract update (replacing "KyAuth offers no passkey") | ~1,500 LOC, 3–4 days |
| P2 | `KyIdentity-server` | Migration (`aaguid`, `provider`, `provider_backing`, `native_device_id`), AAGUID capture at registration, link endpoint over `internal/attest`, list labels and recommendation copy, AQ2 enrolment gate, AQ4 unpair cascade, Node dist rebuild, Go and Vitest tests on both databases | ~800 LOC, 1.5–2 days |
| P3 | Device evidence | §11.3 matrix on the Moto and emulators; recorded evidence | 1 day |
| **Total** | | | **~2,300 LOC, 5.5–7 worker-days** |

Order: P2's link endpoint and vectors first, P1 against staging, then P3. Each needs its own council (security, auth and keyring classes) before merge.

---

## Trust boundary

*Agent-authored design statement; no human review yet.*

- **Trusted:** AndroidKeyStore (StrongBox/TEE) for non-exportable keys and per-use user authentication; Android's Credential Manager to bind the provider and deliver the calling browser's identity; allow-listed browsers to report the true web origin; KyIdentity's Android Key Attestation verifier and current revocation status.
- **Must never happen:**
  - a passkey for any RP ID other than the paired KyIdentity host;
  - a signature without fresh user authentication;
  - a software-backed passkey key;
  - a passkey key exported, synced or backed up;
  - any passkey path touching the TOTP vault key or keyring material;
  - Krotri Auth alone creating or deleting a server credential;
  - the `provider` label affecting any authorisation decision;
  - Krotri Auth becoming required for any account.
- **Tests that must fail if broken:** the RP ID and caller tests, the shared encoder and link vectors, `TestAuthPasskeyLinkAcceptsAttestedCredential` and its refusals, `TestProviderLabelGrantsNoAuthority`, the alias-collision test, and the locked-listing test that asserts no `VaultKek` unwrap.
