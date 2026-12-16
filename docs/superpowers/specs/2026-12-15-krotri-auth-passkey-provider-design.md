# Krotri Auth as an On-Device Passkey Provider

**Status:** Approved design (2026-12-15). Three council rounds are done, and the owner decided AQ1–AQ6 as recommended on 15 Dec 2026 (§13). Design only; this PR changes no code.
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
| Prior art: a secure-element KyIdentity passkey provider existed and was removed on 11 Oct 2026 when Vaultwarden replaced KyPasswords | design `docs/superpowers/specs/2026-09-02-signon-passkey-secure-element-design.md`; removal commit `df9cdf2`; reason `docs/superpowers/specs/2026-10-06-vaultwarden-replaces-kypasswords.md`; product contract `docs/agents/product-contract.md:59` ("KyAuth offers no passkey") |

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

**Decided (owner AQ6, 15 Dec 2026): Krotri Auth serves exactly one RP ID per pairing: the host of the paired KyIdentity.** It does not act as a general passkey manager.

- **Krotri brand:** the paired host. In practice that is `id.krotri.app` in production, `id.staging.krotri.app` only in the `authStaging` debug build (`app/build.gradle.kts:218-227`), or the store-review server when the phone was paired with a review code (`A/pairing/ReviewPairing.kt:57-80`, `REVIEW_ORIGIN`).
- **Ky brand:** the host of the user's paired self-hosted KyIdentity (`PairedAccount.serverUrl`). Nothing else.
- **Routing predicate (single place):** `rpId == normalise(host(PairedAccount.serverUrl))`, exact match only. No parent or sibling domains. The removed provider used the same rule. With no pairing, the provider returns an empty response for every request.
- **Pairing is required (owner AQ1, 15 Dec 2026):** pairing gives a locally held RP ID that a hostile site cannot choose. It also gives a `deviceId` to link the passkey to, and an unpair action that cleans up both sides.
- **Callers:** only privileged browsers on Krotri Auth's compiled-in browser allow-list, pinned by package and signing-certificate SHA-256, matching the Wave 3 Custom Tabs list. Krotri Auth reads the web origin through the Credential Manager calling-app API, with that allow-list as the privileged-browser list. The origin must equal the paired server's origin exactly: `MfaMessage.origin(PairedAccount.serverUrl)`, which keeps a non-default HTTPS port for self-hosted servers. Its host must equal the RP ID.
  - **Native app callers** (an app asking for a passkey for `id.krotri.app` on its own behalf) **are refused at launch.** Every Krotri app reaches KyIdentity through a Custom Tab, so this costs nothing and removes the asset-links path entirely.
- **Other sites:** later, as a separate spec and council. Being a general passkey manager would put Krotri Auth in the business Krotri Vault already does, and would multiply its attack surface.

---

## 5. Key Custody

Each passkey is its own AndroidKeyStore key:

| Property | Value |
|---|---|
| Algorithm | P-256 ECDSA (`ES256`). KyIdentity already accepts ES256 (`internal/webauthn/webauthn.go:44`). ML-DSA-65 is not available in AndroidKeyStore; post-quantum passkeys are out of scope. |
| Backing | `setIsStrongBoxBacked(true)` first, then TEE. After generation, Krotri Auth reads `KeyInfo.getSecurityLevel()` and accepts only `SECURITY_LEVEL_STRONGBOX` or `SECURITY_LEVEL_TRUSTED_ENVIRONMENT`; anything else deletes the key. **No software fallback:** if neither succeeds, creation fails with "This phone can't keep a passkey in secure hardware." This deliberately differs from `DeviceSigningKey`'s plain-key fallback (`A/pairing/DeviceSigningKey.kt:103-106`). |
| User auth | `setUserAuthenticationRequired(true)`, `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG or AUTH_DEVICE_CREDENTIAL)`: one authentication per signature. `setInvalidatedByBiometricEnrollment(false)`: enrolling a new fingerprint or face does not invalidate the key (see Key invalidation below). |
| Locked device | `setUnlockedDeviceRequired(true)`. |
| Attestation | `setAttestationChallenge(SHA-256("kyauth-passkey-attest-v1|" + origin + "|" + deviceId + "|" + b64url(credentialId)))`; see §7. |
| Alias | `kyauth-passkey-v2-<pairingId>-<b64url(credentialId)>`. This starts with `kyauth`, so `SecurityWipe` sweeps it. It never equals a name in `RemovedPasskey.ALIASES`, which are deleted on every start. A unit test pins both properties. |
| Export | Never. Not exportable, not backed up (`allowBackup=false` and the extraction rules exclude the metadata store), not synced. |

**Metadata store:** `passkeys` app-private preferences. Per credential it holds `pairingId`, `rpId`, `credentialId`, `userHandle`, `userName`, `signCount`, `backing` (`strongbox`|`tee`), `state` (`unlabelled`|`linked`|`unlinked`|`not-confirmed`), the signed link proof, `nextRetryAt`, `retryUntil`, and the timestamps of `unknown_credential` answers since the last assertion. All of it is written atomically and survives restarts. None of these is secret. Unpair deletes that pairing's passkeys; wipe deletes all of them. Like the other live prefs files, the store is cleared in place, never with `deleteSharedPreferences` (`AGENTS.md`, `security/` layout entry).

**Authenticator data the provider emits:** `UP=1`, `UV=1`, `BE=0`, `BS=0`, `AT=1` on create. `signCount` starts at 1. Before each signature, Krotri Auth reserves the next value under one lock and commits it to storage. Only then does it sign, so a crash or concurrent request can skip a number but never reuse one. KyIdentity's clone check (`internal/webauthn/webauthn.go:183`) therefore applies. Every Krotri Auth credential is non-backup-eligible.

**AAGUID:** one fixed, newly generated AAGUID per brand (Krotri Auth, Ky Auth), recorded in this spec when implemented. It is self-asserted, so KyIdentity uses it **only for display**, never for trust (§7).

**Key invalidation:** every passkey key is generated with **`setInvalidatedByBiometricEnrollment(false)`**. Android's default is `true`, which would permanently break every Krotri passkey whenever the user adds a fingerprint or face.
- **Why:** the owner's top goal is no lockout. The keys also accept the device credential (PIN, pattern or password). Invalidating them on biometric enrolment would add little: anyone who knows the PIN can already use the key, and anyone who can add a biometric must know that PIN.
- **What still invalidates a key:** removing the screen lock is the only event left that does, by design. Android then throws `KeyPermanentlyInvalidatedException` and the key is gone for good.
- **What Krotri Auth does then:** it marks the passkey broken and offers to remove it. It never re-creates a key silently; the user sets up a new passkey with step-up, and recovery follows §8.

**Vault isolation:** no passkey path touches `VaultKek`, the TOTP vault key or any keyring material. Sign-in uses the signature prompt (`A/security/VaultUnlockPrompt.kt:61-102`), the same path push approval uses, so a locked or broken TOTP vault never blocks sign-in.

---

## 6. Flows

### 6.0 Checks on every request

Both `onBegin*` and the final activity run the same checks. The activity re-checks everything from the pending intent, never trusting what the begin step saw.
1. The caller is an allow-listed browser (package and certificate).
2. The origin is exactly the paired origin (§4).
3. The RP ID equals the paired host.
4. The pairing still exists.
5. `clientDataHash` is exactly 32 bytes.
6. The request parses as WebAuthn JSON.

Any failure ends the request before a prompt.

### 6.1 Create (enrolment)

Entry points:
- **KyIdentity's post-sign-in offer** (#436 §2.5), shown after a fresh password plus TOTP or push sign-in.
- **KyIdentity Settings › Account › Add passkey**, which keeps its existing step-up.
- **Krotri Auth Settings › "Set up Krotri passkey"**, which opens the paired origin's `/#/settings/account` in an allow-listed Custom Tab. The user still signs in and steps up there. Krotri Auth itself never authorises an enrolment.

Ceremony:
1. KyIdentity calls `navigator.credentials.create` (`residentKey: required`, `userVerification: required`, `attestation: none`, `excludeCredentials` filled).
2. Krotri Auth offers a create entry only if every §6.0 check passes **and**:
   - `pubKeyCredParams` includes ES256 (`-7`); otherwise it offers no entry;
   - `user.id` equals the paired account's user ID. KyIdentity's user handle is the user ID (`internal/api/hosted_passkey.go:38`); `PairedAccount.userId`, `A/pairing/PairingStore.kt:15`. A pairing without a user ID gets no create entry.
3. If `excludeCredentials` names a passkey Krotri Auth holds, it returns `InvalidStateError`. It never replaces silently.
4. Krotri Auth generates the key with the attestation challenge and checks its security level (§5). It then shows one BiometricPrompt over a `Signature` for the new key. That single authenticated signature signs the link message (§7.2) and proves the key works. One touch for the whole enrolment.
5. Krotri Auth stores an `unlabelled` record (metadata plus the signed link proof) and returns the WebAuthn create response.
6. The browser sends the response to KyIdentity. Krotri Auth cannot see whether that succeeded.
7. **Registration and labelling are separate.** The passkey is a usable credential from the moment the response is returned. The link only adds a label, so **no link outcome ever deletes a key.** Record states:
   - `unlabelled`: the default. Always offered for sign-in.
   - `linked`: KyIdentity accepted the link proof.
   - `unlinked`: a durable state for servers with no link endpoint (self-hosted, owner AQ5) or a permanent refusal. Still offered for sign-in, indefinitely.
   - `not-confirmed`: KyIdentity repeatedly did not recognise the credential (rules below). Still offered for sign-in.
   - `device_unpaired` (server-side link state only): after a re-pair, until the passkey is re-linked (§6.3).

   How Krotri Auth moves between them:
   - It posts the stored link proof over `ServerTls`, then retries with backoff on later app opens while the answer is `retry` (for example, attestation status unavailable). Retries stop after 30 days; the record stays `unlabelled` and keeps working.
   - A 404 from the link endpoint means `unlinked`.
   - `unknown_credential` can arrive before the browser's registration has committed, so one answer proves nothing. After one, Krotri Auth keeps retrying on app open, at most once a day. The record becomes `not-confirmed` only after `unknown_credential` on at least three attempts spread over at least 7 days. Krotri Auth cannot see whether a sign-in succeeded, so returning **any** assertion clears the recorded `unknown_credential` answers; that errs toward keeping the passkey.
   - **Entering `not-confirmed`** shows, in Krotri Auth Settings on that passkey's row, the warning "Krotri doesn't recognise this passkey" with a **Remove** button. The state is advisory only: the passkey is still offered for sign-in. The key is deleted only when the user taps Remove.
   - **The warning clears**, and the record leaves `not-confirmed`, on the first of these:
     - Krotri Auth returns an assertion with the passkey. The record goes back to `unlabelled`, and the recorded answers are cleared.
     - A link or Check passkey post answers `linked`. The record becomes `linked`.
     - The user taps Remove. The key and record are deleted.

### 6.2 Get (sign-in, step-up, 30-day re-sign-in)

1. `onBeginGetCredential` runs §6.0.
   - If `allowCredentials` is non-empty, it lists only matching credential IDs.
   - If empty (discoverable), it lists this pairing's passkeys.
   - It may list while Krotri Auth's app lock is on, because listing reads only metadata. The old design recorded the same trade-off; exposure is limited to an allow-listed browser on the paired origin.
2. The chosen entry opens the activity. It re-runs §6.0 and re-checks that the credential is still listed, then shows BiometricPrompt over the passkey's `Signature`.
3. It reserves the counter (§5), signs `authenticatorData || clientDataHash` and returns the assertion with `userHandle`. Krotri Auth signs a browser-supplied `clientDataHash` only for a privileged caller (the rule kept from the removed provider).

### 6.3 Remove and reconcile

- **In Krotri Auth:** Settings › Krotri passkey › Remove deletes the key and record locally. Krotri Auth cannot delete a server credential and must not gain that power.
  - **Before deleting the key,** Krotri Auth takes one biometric and signs `kyauth-passkey-removed-v1\n{origin}\n{deviceId}\n{b64url(credentialId)}\n{issuedAtMs}` with that passkey's own key, then posts it.
  - **KyIdentity** verifies the signature against the stored SPKI (with ±5 minutes on `issuedAtMs`) and sets `link_state = 'key_removed'`. This is **non-deleting**: the credential stays until the user deletes it with step-up. Readiness no longer counts it (#436 §9.2 item 5).
  - **If the post fails,** the key is still deleted, and the user is told to remove the passkey in Krotri account settings.
  - **The signal only lowers the readiness count.** At worst it produces a not-ready prompt or a refused deletion. It needs no session.
- **Server-side deletion is not observable through ordinary sign-ins**, so reconciliation is explicit:
  - (a) **WebAuthn credential signals.** When the browser forwards `signalUnknownCredential` / `signalAllAcceptedCredentials` from KyIdentity, Krotri Auth treats a matching unknown-credential signal like one `unknown_credential` answer (§6.1 step 7), never as a deletion. Browser support is **unverified**, so this is optional.
  - (b) **"Check passkey" in Settings.** Krotri Auth re-posts the stored link proof; `unknown_credential` counts toward `not-confirmed` (§6.1 step 7).
  - A `not-confirmed` record shows "Krotri doesn't recognise this passkey" with Remove. It is never deleted silently: the server may simply have been unreachable.
- **Unpair** uses the existing device-signed revoke (`A/pairing/DeviceRevokeClient.kt:35-39`, outcomes `REVOKED`, `REQUIRED_FACTOR`, `FAILED`). It **never deletes a server credential** (AQ4). Per outcome:
  - `REVOKED`: KyIdentity, in the same transaction as the revoke, sets `link_state = 'device_unpaired'` on credentials linked to that device. Krotri Auth deletes the pairing's passkey keys and records.
  - `REQUIRED_FACTOR`: the server refused because this device is a required factor. The pairing stays and passkeys are kept, exactly as for push today.
  - `FAILED` (an HTTP error **or** a transport failure, `A/pairing/DeviceRevokeClient.kt:29-38`) means the remote state is **unknown**: the revoke may have committed even though the response was lost. If the user unpairs locally anyway, Krotri Auth deletes the local keys and records. On the server the link is then either still `linked` or already `device_unpaired`; both are safe, because neither deletes the credential. Settings shows the passkey with its device's last-seen time, and the user deletes it there with step-up.
- **Which events delete the local passkey key.** None of them deletes the server credential (AQ4).

  | Event | Local passkey keys and records | Server link state | Counts toward #436 readiness |
  |---|---|---|---|
  | Unpair on the phone, revoke `REVOKED` | Deleted | `device_unpaired` | No |
  | Unpair on the phone, revoke `FAILED`, user unpairs locally anyway | Deleted | Unknown: `linked` if the revoke never landed, `device_unpaired` if it did | Only while the server still says `linked` (KyIdentity cannot know the key is gone) |
  | Unpair refused, `REQUIRED_FACTOR` | Kept (pairing stays) | Unchanged | Unchanged |
  | Device unpaired from the KyIdentity devices page (administrator or user, phone not involved) | Kept; it keeps signing in | `device_unpaired` | No, until a re-pair and re-link |
  | Re-pair (same server) | **Kept** (only the device signing key rotates) | `device_unpaired` until re-linked | No until re-linked, then yes |
  | Local wipe (`SecurityWipe`, fifth wrong PIN) | Deleted (all pairings); no signal is possible, because the keys need user authentication | Unchanged until the device is unpaired at KyIdentity | Yes while `linked`; the proven-other-passkey rule below prevents lockout |
  | User taps Remove on a passkey | Deleted (that passkey) | `key_removed` if the signed signal lands, else unchanged | No once `key_removed`; otherwise yes, with the rule below preventing lockout |
  | Screen lock removed (key permanently invalidated) | Key unusable; record kept as broken until Remove | Unchanged | Yes while `linked`; the rule below prevents lockout |

  **Why a dead `linked` credential cannot cause a lockout.** Sometimes the key is gone but KyIdentity still says `linked`: after a wipe, a failed revoke, a removed screen lock, or a lost `key_removed` post. KyIdentity still counts that credential. #436 §9.2 item 5 adds the **proven-other-passkey rule** for exactly this case: on a passwordless account, deleting a passkey needs a step-up from a **different** passkey in the same request. A dead credential cannot assert, so the last working passkey can never be deleted on the strength of a dead one. Settings at KyIdentity shows the device's last-seen time so the user can delete the dead credential with step-up.
- **Re-pair never deletes passkey keys.** Re-pair means pairing again with a server this phone is already paired to. Only the device signing key rotates: `DeviceSigningKey.regenerate`, `A/pairing/DeviceSigningKey.kt:89-116`. Every `kyauth-passkey-v2-<pairingId>-*` key and its record stay. This follows AQ4 and the never-delete rule.
  - **Same `pairingId`** (the normal case: `PairingStore.idFor` reuses the server's existing pairing id, `A/pairing/PairingStore.kt:62-66`): aliases are unchanged.
  - **New `pairingId`** (for example, a pairing from before per-server ids): Krotri Auth moves each record to the new id and keeps its alias, so no key is copied or re-created. The alias is a stable name, not a binding.
  - **Server side:** `PairingStore.deviceIdentifier` is stable per server (`A/pairing/PairingStore.kt:40-45`), and KyIdentity upserts the device row on re-registration. When the device re-registers with a new signing key, KyIdentity sets `link_state = 'device_unpaired'` on every credential linked to that device. Those passkeys keep working for sign-in.
  - **Re-link.** After the re-pair succeeds, Krotri Auth proves possession of each kept passkey key and asks KyIdentity to re-link it. Each key needs its own per-use biometric; the user is asked once per passkey, normally one. The re-link proof is a signature from the passkey key over `kyauth-passkey-relink-v1\n{origin}\n{deviceId}\n{b64url(credentialId)}\n{issuedAtMs}`, sent with the key's original attestation chain.
  - **What KyIdentity checks** before setting `linked` and the current `native_device_id`:
    - the chain verifies as in §7.2;
    - its leaf key equals the stored SPKI;
    - the signature verifies under that key;
    - `issuedAtMs` is within ±5 minutes;
    - the credential and the re-registered device belong to the same user;
    - the credential is currently `device_unpaired` for that device ID.
  - **Not re-linked:** if the user skips the prompt or the post fails, the passkey stays `device_unpaired` on KyIdentity and keeps working. Krotri Auth offers "Re-link passkey" in Settings.
  - **Not covered:** an explicit unpair (above) is not a re-pair; it removes that pairing's local passkeys.
- **Session termination vs credential removal.** Sign out everywhere, device revoke and push unpair end sessions and approvals. None of them removes a passkey. Removing a passkey is always its own step-up deletion in Settings (#436 §4.5 cascades from that deletion).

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
1. The chain verifies with the existing verifier (`internal/attest`), pinned to `org.kysecurity.authenticator` and its signing digests, at `tee` or `strongbox`. **Current revocation status is required for linking**, through a dedicated check that is stricter than the shared verifier. The shared verifier treats a disabled feed as known-good and accepts a list up to three `max-age` periods old (`internal/attest/status.go:72-90`). The link check requires the feed to be **enabled** and its last successful load to be within one `max-age`. Otherwise it answers `retry`, and the credential stays as it is.
2. The attested challenge matches this origin, device and credential.
3. The leaf public key equals the SPKI stored for `credentialId`. If no credential with that ID exists, KyIdentity still verifies the chain and checks the signature against the **attested leaf key** before it answers `unknown_credential`. An unproven request gets the same refusal as any bad proof.
4. The signature verifies under that SPKI.
5. `credentialId` belongs to the same user as `deviceId`, which is an active pairing.

On success, KyIdentity records `provider = 'krotri-auth'`, the attested `backing`, and `native_device_id` on that credential. A credential that exists but fails a check answers `retry` or a refusal. `unknown_credential` is returned only after a valid chain and signature for a credential ID KyIdentity does not hold, so it is not an existence oracle for third parties.

The link grants nothing. It cannot create, enable or extend a credential, and it never changes sign-in, step-up or recovery decisions. That is why it needs no session. It is rate-limited per IP and per device, idempotent, and refused for a credential that is already linked to a different device. A forged or replayed link can at most re-apply a true label.

### 7.3 What KyIdentity does with the label

- **Passkey list:** "Krotri Auth · <device name> · secure hardware (StrongBox|TEE) · this phone only". Unlinked passkeys show a provider name from the AAGUID when it is known, else "Passkey".
- **Recommendation:** the offer and Settings copy say "Recommended: save it in Krotri Auth" on Android 14+. If the account has no Krotri Auth passkey and Krotri Auth is paired, Settings shows a "Set up in Krotri Auth" row.
- **Never required:** no policy, gate or admission check reads `provider`. Accounts without Krotri Auth keep every other passkey type, password plus second factor, and push approval. A test pins this (§11.2).
- **No accounting role:** #436 §9.2's recovery-readiness guard deliberately ignores provider labels, including this one (§8).

### 7.4 Schema (KyIdentity, next migration)

`aaguid` is added by #436 F1 (display only). This spec adds `provider TEXT NOT NULL DEFAULT ''`, `provider_backing TEXT NOT NULL DEFAULT ''`, `native_device_id TEXT` (nullable) and `link_state TEXT NOT NULL DEFAULT ''` (`linked`|`device_unpaired`) to `webauthn_credentials`. Both SQLite and PostgreSQL. Restore keeps them. Self-hosted behaviour is unchanged unless AQ5 says otherwise.

---

## 8. Recovery When the Phone Is Lost (No New Lockout)

The owner's Q4 concern is a circular dependency: Krotri Vault needs the keyring, the keyring needs sign-in, and sign-in needs the passkey in Krotri Vault. This design avoids it in two layers.

1. **Krotri Auth adds no circle.** The passkey key is unlocked by the phone's own biometric or screen lock. Krotri Auth holds no keyring key (§5).
2. **Phone loss is handled by #436 §9.2's recovery-readiness guard, not by anything Krotri Auth-specific.**
   - Krotri Auth often holds the user's push approval, TOTP **and** passkey, so losing the phone can remove every factor at once. Counting factors per credential, or trusting a provider label, cannot detect that: registration completes before any link, and two factors can sit on the same phone.
   - The guard therefore uses only facts KyIdentity holds (#436 §9.2 item 5 is the contract; this is a summary):
     - **Password-holding accounts** (`hasNoPassword` false; guided OPAQUE accounts included): ready means a **confirmed** current recovery-code generation with **at least two unused codes**, plus a policy-permitted replacement method **with capacity**. TOTP always has capacity. WebAuthn has capacity only below 10 passkeys, because a recovery step-up cannot authorise a deletion. Two codes are needed because the phone-loss path spends one on the recovery sign-in and one on the step-up for the replacement enrolment. Enrolled factor counts never make an account ready.
     - **Unpaired passkeys do not count.** A credential KyIdentity has marked `device_unpaired` (§6.3) is left out of the readiness count. That is a server-held fact, not a provider label, so the guard stays label-free (#436 §9.2 item 5, proof 25). For example, a passwordless account with one Krotri Auth passkey and one other passkey is ready. After a `REVOKED` unpair it is **not ready**: it has one counted passkey, so it is prompted to add another, and a deletion of the remaining one is refused.
     - **Passwordless accounts:** ready means **two counted passkeys** while policy permits WebAuthn. Replacement also needs capacity: at most 9 passkeys, or delete the lost one first with an ordinary passkey step-up. That is redundancy only: both could be on this phone.
   - **Two prompts, kept separate:**
     - **Readiness prompt (enforced side, label-free).** Shown whenever KyIdentity reports the account not ready (#436 §9.2 item 5). It asks for confirmed recovery codes (password accounts) or another counted passkey (passwordless accounts). It is the only prompt tied to a server decision, and that decision never reads `provider`.
     - **Off-phone advice (advisory only).** For a passwordless account that is *ready* but whose counted passkeys may all sit on this phone, the UI may add: "Ready, but we recommend a passkey off this phone, such as a security key or another device." Krotri Auth shows it from a local fact: it holds one of the account's passkeys. KyIdentity's offer may show it from the advisory `provider`/AAGUID copy (#436 §9.2 items 3–4). It changes no state, gates nothing and can be dismissed. Readiness and every decision are the same whether or not it is shown.
   - Neither prompt ever blocks sign-in.
3. **Replacement after loss:**
   - **Password accounts:** password plus one recovery code signs in. One more code authorises the step-up that enrols a replacement TOTP or passkey. The user then pairs the new phone and sets up a new Krotri Auth passkey with normal step-up, and finally deletes the lost phone's passkey and device.
   - **Passwordless accounts:** sign in with the other passkey, then do the same.
   - **Organisation members:** an administrator can also reset MFA.
   - The keyring Emergency Kit (`KYR1`) restores E2EE data after sign-in. It is not a sign-in method (`docs/KEYRING.md:6-8`).
4. **No surprise loss.** Nothing in Krotri Auth or the link deletes a server credential (§6.3, AQ4). Deletions go through KyIdentity's step-up and readiness guard.

## 9. Interaction with Push MFA and Sign-On

- **Separate credentials, separate keys.** Push approval uses the device signing key (`A/pairing/DeviceSigningKey.kt`). The passkey uses its own key per credential. One cannot be used as the other.
- **Factor accounting:** a UV passkey sign-in is both factors under KyIdentity #425 (#436 §2.2). Push approval stays a second factor after a password. A user with both can sign in either way.
- **Push requests while signing in with a passkey:** none. The passkey path never raises a push.
- **AccountManager sign-on** (`A/signon/`, Mail via `TrustedConsumers`) is unchanged. It keeps its device assertion and its own `acr`. The post-launch broker in #436 §8 stays a separate spec.
- **Password reset:** KyIdentity lets a fresh UV passkey assertion start a reset, and never lets push approval or AccountManager sign-on do so (`internal/api/recovery.go:388-391`). A Krotri Auth passkey is a UV passkey, so under current code it already qualifies. The owner confirmed this explicitly (AQ3, 15 Dec 2026). Push and sign-on stay excluded.
- **Demo mode** (`DemoMode`, Play review): the provider returns empty responses and the passkey rows are hidden. Reviewers pair with the review code (`A/pairing/ReviewPairing.kt`) to see the real flow against the review server.

---

## 10. Distribution

### 10.1 Play (Krotri brand, `krotriPlay`)

- The manifest declares the provider service with `android.permission.BIND_CREDENTIAL_PROVIDER_SERVICE`, the `android.service.credentials.CredentialProviderService` intent filter, and the `android.credentials.provider` metadata XML (passkey capability only; no password or other types).
- **Play Console:** no credential-provider declaration form is known as of this spec (**unverified**; check Policy › App content during submission). Update the Data safety form. The private key and metadata stay on the device. The link proof does send the credential ID, the device ID and an attestation chain to the user's own KyIdentity, for account management only. Review whether Play counts that as collected "device or other IDs" and declare accordingly, never shared. Update the listing's description of passkeys.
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
| Phishing site asks for the Krotri passkey | The browser binds the origin; Krotri Auth also requires the exact paired origin and an RP ID equal to the paired host. A look-alike domain matches nothing. |
| Malicious app claims to be a browser and supplies a false origin or `clientDataHash` | Callers must be allow-listed browsers pinned by package and certificate. Native callers are refused at launch. |
| Malicious app calls the provider service directly | Only the system can bind it (`BIND_CREDENTIAL_PROVIDER_SERVICE`). The activity is not exported to other apps' intents. It runs only from a Credential Manager pending intent. |
| Thief has the phone but not the screen lock | Every signature needs strong biometric or device credential. The key also needs an unlocked device. |
| Thief has the phone and knows the screen lock | Same boundary as any platform passkey (#436 §9.1). Response from another sign-in: **delete the passkey** (step-up; cascades through #436 §4.5), and separately unpair the device to stop push approvals. Signing out everywhere ends sessions but does not remove the passkey. |
| Malware extracts the key | The key is non-exportable in StrongBox/TEE. Malware with root on an unlocked phone can still request signatures while the user authenticates. This is out of scope, as for every Android authenticator. |
| Cloned or replayed credential | `BE=0` plus a strictly increasing counter means KyIdentity refuses regressions. A clone needs the hardware key. |
| Device without secure hardware | Creation fails closed. There is no software key. |
| Forged Krotri Auth label | Needs an attestation chain for `org.kysecurity.authenticator` under our signing digests, with a challenge bound to this credential and device, plus a signature from the credential key. |
| Label used for authority | No decision reads `provider`. A test pins this. |
| Locked app reveals that a passkey exists | Accepted. Only to an allow-listed browser on the paired RP ID. |
| Circular lockout | No keyring dependency; recovery codes gate; no automatic server deletion (§8). |
| Someone who knows the PIN adds their own fingerprint, then uses it | Accepted (`setInvalidatedByBiometricEnrollment(false)`). The PIN alone already unlocks the key, so this adds no access, and adding a biometric needs the PIN. Mitigation is the same as the row above. |
| Old aliases resurrected | New alias family. `RemovedPasskey` keeps deleting the old names. A test pins that they never collide. |

**Residual risks (accepted):**
- **Removing the screen lock** permanently invalidates every Krotri Auth passkey on the phone. This is the only invalidation event; enrolling a biometric is not one. Recovery is through #436 §9.2's readiness rules and §8 here.
- **Someone who holds the phone and knows its PIN** can use the passkey, as with every platform passkey, and can also add their own biometric without breaking it.
- **Platform behaviour marked unverified** elsewhere in this spec: browser routing, AAGUID survival and de-Googled ROMs.
- **A dead credential still counted toward readiness** after a wipe, a failed revoke, a removed screen lock or a lost `key_removed` post. Effect: readiness can read higher than reality, so a not-ready prompt may not appear. It cannot cause a lockout, because the proven-other-passkey rule (#436 §9.2 item 5) refuses any passkey deletion that isn't stepped up by a different, working passkey.

### 11.2 Automated tests

**Krotri Auth (JVM, `testKrotriPlayDebugUnitTest`, `testKrotriFdroidDebugUnitTest`, `testKyFdroidDebugUnitTest` and the other brand-qualified tasks in `AGENTS.md`):**
- RP ID predicate: paired host only; parent, sibling and unpaired hosts refused; Krotri staging only in the staging build.
- Caller and origin: allow-listed browser accepted; unlisted browser, wrong certificate, native caller and origin mismatch refused before any prompt.
- Encoders: authenticator data flags (`UP UV AT`, `BE=0 BS=0`), COSE ES256 key and `signCount` increments, checked against **golden vectors shared with KyIdentity's `internal/webauthn` tests**.
- Link message and attestation challenge golden vectors, shared with KyIdentity.
- Alias rules: prefix `kyauth`, never in `RemovedPasskey.ALIASES`.
- Demo mode returns empty responses.
- Key spec: `PasskeyKeySpecTest` builds the passkey `KeyGenParameterSpec` through the production builder and asserts `isInvalidatedByBiometricEnrollment() == false`, `isUserAuthenticationRequired()`, timeout 0 with strong biometric or device credential, `isUnlockedDeviceRequired()`, and EC P-256 sign-only. If the framework class is unavailable to the JVM, this runs as an instrumented test.
- Ceremony checks (§6.0, §6.1 step 2): wrong-length hash, missing ES256, `user.id` not the paired user, and an `allowCredentials` list that excludes ours are all refused before a prompt. The final activity refuses a tampered pending intent. The origin with a non-default port matches only the exact port.
- Counter reservation: concurrent assertions never reuse a value; a simulated crash after reservation skips a value.
- Lifecycle: no link outcome deletes a key. `linked`, `unlinked` (404) and `retry` transitions are covered. A single early `unknown_credential` changes nothing; three over 7 days with no sign-in make the record `not-confirmed`, and only the user's Remove deletes it. An `unlinked` passkey still signs in after 30 days. Unpair `REVOKED`, `REQUIRED_FACTOR` and `FAILED` outcomes are covered, and unpair sends no server deletion. `not-confirmed` shows the warning, and clears on an assertion, a `linked` answer or Remove.
- Re-pair: re-pairing with the same `pairingId` and with a new one deletes no `kyauth-passkey-v2-*` key and no record, and only the device signing key changes. The kept passkey signs in before and after re-link. A re-link proof sets `linked`. A skipped or failed re-link leaves the passkey `device_unpaired` and still usable. KyIdentity side: `TestAuthPasskeyRelinkAfterRepair` covers acceptance, and refuses a wrong SPKI, a bad signature, a stale `issuedAtMs`, another user's device, and a credential not in `device_unpaired`.

**Krotri Auth (instrumented, the brand-qualified `compile…AndroidTestSources` tasks in `AGENTS.md` plus device runs):**
- Key generation tries StrongBox, then TEE; `KeyInfo` security level is checked; a software key is refused; the key is not exportable; per-use authentication is required; removing the screen lock invalidates the key and the passkey shows as broken; the generated key's `KeyInfo.isInvalidatedByBiometricEnrollment()` is false.
- Listing works with the app locked and never unwraps `VaultKek`.
- Wipe and unpair delete keys and records.

**KyIdentity (Go, SQLite and PostgreSQL):**
- `TestAuthPasskeyLinkAcceptsAttestedCredential`, plus refusals: wrong package, wrong digest, software level, challenge mismatch, SPKI mismatch, bad signature, other user's credential, inactive pairing, a credential linked to another device, a revoked attestation status, and `retry` when the status feed is disabled or stale.
- `TestKeyRemovedSignal` (KyIdentity): a valid removed-signal signature sets `key_removed` without deleting the credential; a bad signature or a stale `issuedAtMs` is refused; and a `key_removed` credential leaves the readiness count.
- `TestDeadLinkedCredentialCannotEnableLockout` (KyIdentity, mirrors #436 proof 25): a passwordless account has one working passkey and one `linked` Krotri Auth credential whose key is gone (wiped). Deleting the working passkey is refused, because its step-up cannot come from a different passkey.
- Krotri Auth JVM: Remove signs and posts the removed signal before deleting the key; if the post fails, the key is still deleted and the user sees the manual-removal message.
- `TestUnpairedAuthPasskeyLeavesReadiness`: a passwordless account with one linked Krotri Auth passkey and one other passkey is ready; after a `REVOKED` unpair it is not ready, deleting the other passkey is refused, and sign-in with it still works; after re-pair and re-link it is ready again. This mirrors #436 proof 25.
- `TestUnpairNeverDeletesPasskey`: device-signed and administrative unpair mark the link `device_unpaired` in the revoke transaction and leave the credential; re-registration of the same device ID marks its linked credentials `device_unpaired`.
- `TestAuthPasskeyLinkNeedsFreshEnabledStatus`: a disabled feed, or a list older than one `max-age`, answers `retry`.
- `TestAuthPasskeyLinkResponseContract`: the exact answer set (`linked`, `unknown_credential`, `retry`, refusal, 404 when not offered). `unknown_credential` is returned only for a verified chain plus a signature under the attested leaf key.
- Krotri Auth JVM: lifecycle state and `unknown_credential` evidence survive a process restart; an assertion clears the evidence; a revoke whose response is lost counts as `FAILED` and leaves the server credential intact.
- `TestLinkedAndUnlinkedPasskeysResetAlike`: password-reset eligibility is identical for linked and unlinked UV passkeys, and push or AccountManager sign-on never qualifies.
- `TestPhoneLossRecoveryEndToEnd`: password account with push, TOTP and a Krotri Auth passkey all on one lost phone, plus confirmed codes: it recovers through a recovery code, enrols a replacement and deletes the old credentials. Repeat for a passwordless account with a second passkey.
- `TestProviderLabelGrantsNoAuthority`: sign-in, step-up, recovery, #425 admission, readiness and deletion refusals give identical results with and without `provider`. Showing or dismissing the off-phone advice changes no server state.
- The #436 proofs 21–22 (provider-label neutrality and recovery readiness) cover the guard.
- Migration idempotence and restore coverage for the new columns.

### 11.3 Device matrix (manual, recorded as evidence)

- **An Android 14 Moto G Play 2024**: create, sign in, cancel, wrong account, excluded credential, provider turned off, app locked, airplane-mode link retry, a registration the user abandons (the record reaches `not-confirmed` and the user removes it), offline unpair then re-pair, screen-lock removal, unpair, wipe.
- **Biometric enrolment with biometric plus device credential (unverified until tested on real hardware):** on a phone with both a fingerprint and a PIN, create a passkey, then add a second fingerprint (and, where supported, a face). The passkey must still sign in by fingerprint and by PIN. Then remove the screen lock: the passkey must show as broken and offer Remove. Record the OEM, Android version and StrongBox/TEE backing for each run.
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

## 13. Owner Decisions (15 Dec 2026)

The owner answered all six questions on **15 Dec 2026**, each as recommended. The body above is the contract.

1. **AQ1: Require Krotri Auth to be paired before it can hold a Krotri passkey? — Decided 15 Dec 2026: yes, as recommended.**
   *Rationale and decision:* yes. Pairing fixes the RP ID locally, gives a device to link to, and gives a clean removal path. Unpaired Krotri Auth stays a TOTP app.
2. **AQ2: Use #436 §9.2's recovery-readiness guard, not a Krotri Auth-specific gate, and have the Krotri Auth offer always ask for confirmed recovery codes (password accounts) or a second passkey (passwordless accounts) when the account is not ready? — Decided 15 Dec 2026: yes, as recommended.**
   *Rationale and decision:* yes. KyIdentity cannot tell which phone a factor lives on, and the link arrives after registration. One label-free rule in KyIdentity is enforceable, and no label can game it. It proves a recovery method exists; the copy asks users to keep it off the phone. The offer is where users who keep everything on one phone are caught.
3. **AQ3: May a Krotri Auth passkey start a forgotten-password reset, like any other UV passkey? — Decided 15 Dec 2026: yes, as recommended.**
   *Rationale and decision:* yes. It is a user-verified, hardware-bound passkey, at least as strong as a synced one. The 30 Nov rule ("KyAuth alone never resets a password") was about push approval, which stays excluded.
4. **AQ4: When Krotri Auth is unpaired, keep its passkey on KyIdentity (marked "device unpaired") and offer a normal step-up deletion, rather than deleting it automatically? — Decided 15 Dec 2026: yes, as recommended.**
   *Rationale and decision:* yes, keep and offer. Unpair is device-signed and completes locally even when offline. Letting it delete a sign-in credential would give the link authority, and could remove a route the readiness guard counts.
5. **AQ5: Ship the provider in Ky (self-hosted) builds, and offer the link endpoint in self-hosted KyIdentity? — Decided 15 Dec 2026, as recommended: the provider ships in every flavour; the link and labels are hosted-only at launch.**
   *Rationale and decision:* ship the provider in every flavour; at launch, offer the link and labels in hosted mode only. Self-hosted KyIdentity stays unchanged (the #436 invariant), and its users still get a working device-bound passkey.
6. **AQ6: Launch scope: Krotri RP IDs only, no other sites? — Decided 15 Dec 2026: yes, as recommended.**
   *Rationale and decision:* yes. Other sites, if ever, follow in a separate spec and council.

---

## 14. Sizing

| # | Repo | Scope | Estimate |
|---|---|---|---|
| P1 | `KyAuth-android` | Provider service and activity (API 34+); §6.0 checks in both steps; per-credential Keystore keys with attestation and a security-level check; counter reservation; unlabelled/linked/unlinked/not-confirmed lifecycle with link retry, signals and Check passkey (no automatic deletion); encoders with shared vectors; Settings rows and the Android 12–13 line; demo-mode guard; wipe/unpair cleanup; manifest; JVM and instrumented tests; `docs/agents/product-contract.md` update | ~2,000 LOC, 5–6 days |
| P2 | `KyIdentity-server` | Migration (`provider`, `provider_backing`, `native_device_id`, `link_state`; `aaguid` comes from #436 F1); link endpoint over `internal/attest` with required current status; list labels and recommendation copy; unpair marking; Node dist rebuild; Go and Vitest tests on both databases, including phone-loss recovery | ~900 LOC, 2–2.5 days |
| P3 | Device evidence | §11.3 matrix on hardware and emulators, including lifecycle and phone-loss runs; recorded evidence | 2–3 days |
| **Total** | | | **~2,900 LOC, 9–11.5 worker-days** |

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
  - Krotri Auth alone creating or deleting a server credential, including through unpair;
  - signing for a request whose caller, origin, RP ID, pairing, user or hash checks fail in the final activity;
  - reusing a signature counter value;
  - the `provider` label affecting any authorisation decision;
  - Krotri Auth becoming required for any account.
- **Tests that must fail if broken:** the RP ID and caller tests, the shared encoder and link vectors, `TestAuthPasskeyLinkAcceptsAttestedCredential` and its refusals, `TestProviderLabelGrantsNoAuthority`, the alias-collision test, and the locked-listing test that asserts no `VaultKek` unwrap.
