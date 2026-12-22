# KyAuth Android Client

KyAuth is the native Android authenticator for the KySecurity suite.

## Purpose

KyAuth pairs an Android device with KyIdentity. It stores TOTP entries in an encrypted local AES-256-GCM vault file, with or without a pairing. It also provides a local biometric lock and an optional PIN unlock.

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

## DOX framework

### Update After Editing

- Keep this root file under 16 KB; put new detail in the child doc that owns it.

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

A UAT build for the owner's phone: `./gradlew -PauthStaging=true :app:assembleKrotriPlayDebug`. Only Krotri debug
variants honour it; `IDENTITY_SERVER` becomes `https://id.staging.krotri.app` and the app ID stays
`org.kysecurity.authenticator`, the only ID Firebase knows, so it installs in place over a debug build.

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

- `docs/agents/product-contract.md` — KyAuth Android product behavior and security contracts; read before changing app behavior.

- `docs/AGENTS.md` — mdBook manual, chapter ownership and documentation checks.

- `scripts/tls-fixtures/` — native TLS peers, public debug resources and host calibration.

## Product icon

Use the Krotri Rookery mark (crow in a tree) on the right of the Play feature graphic. Keep the Auth shield beside the wordmark.

App/launcher assets use the Busnes.app-site Systems stamp family. Regenerate platform sizes from the matching master in `../Busnes.app-site`; preserve resource names and adaptive foreground safe margins. Header and lock-screen artwork use `icons/kypost.png` as `kypost_hero`; launcher assets remain KyAuth.

## Release notes

- `CHANGELOG.md` owns pending application release notes and upgrade impact. A version bump alone does not publish a release.
- `.github/workflows/release.yml` runs only via `workflow_dispatch` on `main` with the target `version` input (`concurrency: release`, never by pushing tags by hand). `validate-and-build` verifies `main` ancestry, monotonic `versionCode` / non-decreasing `versionName`, runs `scripts/check-no-binaries.sh` and `scripts/release-notes.py`, builds unsigned `krotriPlay` AAB and all four APKs (`krotriGithub`, `krotriFdroid`, `kyGithub`, `kyFdroid`), verifies non-Play Google-free dependencies and no fixtures, and uploads unsigned artifacts + Play metadata. Read-only `inspect-unsigned` (`permissions: { contents: read }`, no `id-token`, no environment, no checkout) runs canonical ZIP validation (accepting local extra fields up to 16 KiB, central-directory extra fields, standard mode bits, and `aapt2 optimize` mixed-case short `res/` names; refusing prepended/trailing bytes, archive/entry comments, gaps, ZIP64, header mismatches, encryption, unsupported methods, unsafe names, Unicode NFC/NFD collisions, case collisions outside `res/`, corrupt CRC/deflate streams, and zip bombs) and inspects all five unsigned artifacts with pinned `aapt2` (`36.0.0`) and SHA-256-pinned Google `bundletool` (`applicationId`, `versionName`, `versionCode`, non-debuggable, single `base` module, exact expected native libs, no fixtures, and manifest `org.kysecurity.release.brand`/`channel` consistency — which catches mislabelled/swapped files, while compromised-dependency protection relies on `gradle/verification-metadata.xml`, commit-pinned Actions, and review) before emitting verified SHA-256 digests. Isolated `sign-and-publish` (`environment: release`, no checkout, no `bundletool`/`aapt2`) re-checks `main` ancestry, reads `gradle/release-signing-cert-sha256.txt` at `github.sha` (failing closed when empty), verifies all five inspected digests, checks keystore certificate SHA-256 before signing, signs AAB (`jarsigner -sigfile RELEASE`) and all four APKs (`zipalign -P 16` + `apksigner` v2/v3 only, `--v1-signing-enabled false`, verified at `--min-sdk-version 31`), checks certificate SHA-256 on every signed file, verifies decompressed-entry equivalence via a single entry point, attests provenance and verifies the bundle locally, retains `release-assets` and `play-bundle` for 7 days, creates `refs/tags/v<version>` via Git Refs API and reads it back, uploads to a draft release (`--verify-tag --draft`), verifies uploaded asset names, `state=uploaded`, sizes, and `sha256:` digests by release ID, and publishes (`draft=false`). `publish-play` uploads the signed bundle to Play internal testing when `PLAY_SERVICE_ACCOUNT_JSON` is set. Halfway recovery: a failed release can leave a harmless public provenance record; once `refs/tags/v<version>` exists it is public and must never be deleted or moved; never publish a partial draft, fix the failure, and bump `versionCode` + `versionName` on `main`.
- For each version code, add separate English notes (1–500 characters) under
  `store/play/en-US/changelogs/` for Krotri Auth and `fastlane/metadata/android/en-US/changelogs/`
  for KyAuth. Name each file `<versionCode>.txt`. Only the Krotri notes go to Play.
- Android CI runs `python3 scripts/release-notes.py`, `python3 scripts/test-release-publication.py`,
  and `python3 -m unittest discover -s scripts -p 'test_*.py' -v` (verifying the byte-identical
  shared `scripts/release_verify.py` SHA-256, `scripts/release_config.json` + `release.yml`
  parity, call-site guards, and hostile fixtures) before Gradle.
