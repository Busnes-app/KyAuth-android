# KyAuth for Android

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/15921/badge)](https://www.bestpractices.dev/projects/15921)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Busnes-app/KyAuth-android/badge)](https://scorecard.dev/viewer/?uri=github.com/Busnes-app/KyAuth-android)

KyAuth is the Android authenticator for the KySecurity suite. It pairs a
phone with your self-hosted [KyIdentity](https://github.com/Busnes-app/KyIdentity-server) server
and gives you:

- **Push MFA.** Approve or deny a KyIdentity sign-in with number matching and one fingerprint.
  It works while KyAuth is locked, without opening the vault.
- **TOTP codes.** Scan a QR or add accounts by hand. Codes are encrypted on the device, behind a
  biometric (and optional PIN) lock.
- **App sign-on.** Suite apps such as KyPost sign in through KyAuth's Android account, with one
  biometric per sign-in and no password typed.

KyAuth is not a password manager. Passwords and passkeys for other sites belong in the
[Bitwarden](https://bitwarden.com/) app, pointed at your Vaultwarden.

## Requirements

- Android 12 (API 31) or newer.
- A secure screen lock (PIN, pattern or password). The vault key is bound to it; KyAuth will not
  run without one.
- For push MFA and app sign-on: a KyIdentity server reachable over HTTPS. Local TOTP code generation works without KyIdentity.

## Install and use independently

Install Krotri Auth from [Google Play](https://play.google.com/store/apps/details?id=org.kysecurity.authenticator).
From [GitHub Releases](https://github.com/Busnes-app/KyAuth-android/releases), choose
`kyauth-v<version>-github.apk` for a self-hosted server or
`krotri-auth-v<version>-github.apk` for a Krotri Account.
For a GitHub APK, check the release’s certificate digest and SHA-256 provenance. KyAuth is not
on F-Droid yet, although the repository has an F-Droid build. Keep the same channel/signer for updates.

To use local TOTP, set a secure device lock, tap **Use KyAuth without KyIdentity**, unlock, then on **Vault** scan the site’s authenticator
QR or enter its setup key, and confirm a generated code at that site. Pairing KyIdentity is
not required for this path. Save that site’s recovery codes separately: KyAuth has no
backup, export or sync.

Setup keys must contain at least 80 bits (10 bytes after Base32 decoding). The
service chooses the key length, and RFC 4226's 128-bit minimum is a requirement on
the service, so a key of 80 to 127 bits (such as a 16-character Base32 key) is
accepted and its card shows its codes with a short-key warning. A key under 80 bits
is refused when scanned, added or substituted. An older entry with such a key stays
in the vault with its name, website, notes and original secret, but shows
**Unavailable** and instructions to set up two-step verification again with the
account provider. Long-press it to edit its details; unchanged legacy secrets can
be retained while you arrange a replacement.
Use the provider's recovery/sign-in process to get a new authenticator setup and
confirm its code there. Do not pad, extend or otherwise change a secret on your
own: it must match the provider. No records are automatically deleted or migrated.

For push/sign-on, first install [KyIdentity](https://github.com/Busnes-app/KyIdentity-server),
then follow [Getting started](#getting-started). Configure FCM/APNs relay or UnifiedPush
on the server as appropriate and observe a real browser sign-in request and approval.
Unit tests and pairing success alone do not prove background delivery.

## Builds

| Build | Brand | Channel | Sign-in request delivery | QR scanner |
|---|---|---|---|---|
| `krotriPlay` | Krotri Auth | [Google Play](https://play.google.com/store/apps/details?id=org.kysecurity.authenticator) | Firebase (default) or UnifiedPush | Built-in (ZXing) |
| `krotriGithub` | Krotri Auth | GitHub releases | UnifiedPush only, no Google code | Built-in (ZXing) |
| `krotriFdroid` | Krotri Auth | Krotri F-Droid repo | UnifiedPush only, no Google code | Built-in (ZXing) |
| `kyGithub` | KyAuth | GitHub releases | UnifiedPush only, no Google code | Built-in (ZXing) |
| `kyFdroid` | KyAuth | Main F-Droid repo | UnifiedPush only, no Google code | Built-in (ZXing) |

All five share one app ID (`org.kysecurity.authenticator`), so only one can be installed at a time.
Play builds are re-signed by Google Play; GitHub and Krotri F-Droid APKs use the release key; main
F-Droid builds reproducibly from source. Switching signer requires uninstalling, then pairing again.

### UnifiedPush

With UnifiedPush, KyIdentity sends sign-in requests straight to your own distributor, such as
[ntfy](https://ntfy.sh), with no Google relay in between. Requests are end-to-end encrypted
(RFC 8291): the distributor sees when a request is sent, never what it says.

On GitHub and F-Droid builds, install a distributor before pairing; the app asks you to pick one when it shows the pairing screen.
On Google Play builds, switch in **Settings → Sign-in request delivery**.

A distributor on your LAN (a private IP) needs `KYIDENTITY_ALLOW_PRIVATE_CALLBACKS=true` on the
KyIdentity server. It is off by default.

## Getting started

1. In KyIdentity, start pairing a new device to get a pairing QR code.
2. In KyAuth, tap **Scan QR code** and scan it within 90 seconds, or enter the server URL and
   pairing token and user ID by hand. This build needs a KyIdentity with pairing proof v1.
3. Confirm with your fingerprint. KyAuth now receives your sign-in requests.

## What to know before you rely on it

- **No backup, export or sync, by design.** Your TOTP entries live only on this phone. If you
  lose it, you lose them. Recover KyIdentity access with your recovery codes or an admin MFA
  reset, and keep each site's own recovery codes.
- **It locks itself.** KyAuth locks when it leaves the screen and after idle time (5 minutes by
  default, set in Settings). A copied code clears from the clipboard when it expires, if it is
  still there; after you switch apps, when you next return to KyAuth (Android hides the clipboard
  from apps in the background).
- **Five wrong PINs wipe it.** After the fifth failed PIN, KyAuth erases its local data and keys.
- **Release builds** block screenshots, disable Android backup, and refuse plain HTTP.

## Building

Clone this repository, install the Android SDK required by `app/build.gradle.kts`, and
set `ANDROID_HOME` or a gitignored `local.properties` SDK path. For a local evaluation,
`./gradlew installKyFdroidDebug` builds/installs a development APK on a connected Android
12+ test device without Firebase. It cannot update a differently signed release.

Any JDK 17 or newer can start the build. The Gradle wrapper fetches Gradle, and Gradle provisions
the JDK 25 its daemon needs.

```bash
./gradlew assembleKrotriPlayDebug          # or assembleKrotriGithubDebug, assembleKrotriFdroidDebug, assembleKyGithubDebug, assembleKyFdroidDebug
./gradlew testKrotriPlayDebugUnitTest testKrotriGithubDebugUnitTest testKrotriFdroidDebugUnitTest testKyGithubDebugUnitTest testKyFdroidDebugUnitTest \
  lintKrotriPlayDebug lintKrotriGithubDebug lintKrotriFdroidDebug lintKyGithubDebug lintKyFdroidDebug
./gradlew connectedKrotriPlayDebugAndroidTest   # needs an emulator; Keystore tests temporarily set a screen-lock PIN
# A physical-device check is still needed for real push, biometrics and hardware attestation.
```

Release builds are signed only when signing material is present, either as `KYAUTH_KEYSTORE`,
`KYAUTH_STORE_PASSWORD`, `KYAUTH_KEY_ALIAS` and `KYAUTH_KEY_PASSWORD` environment variables or in
a git-ignored `keystore.properties` (`storeFile`, `storePassword`, `keyAlias`, `keyPassword`).
Without them, `assemble*Release` produces an unsigned APK.

## Releasing

Bump `versionCode` and `versionName`, add `<versionCode>.txt` to both
`fastlane/metadata/android/en-US/changelogs/` and `store/play/en-US/changelogs/`,
then push a `v<versionName>` tag. The Release workflow signs the `krotriGithub`, `krotriFdroid`, `kyGithub`, and
`kyFdroid` APKs and publishes them with SHA-256 sums, build provenance and the signing certificate digest. It reads
the `release` environment's secrets: `KYAUTH_KEYSTORE_BASE64` (`base64 -w0` of the keystore),
`KYAUTH_STORE_PASSWORD`, `KYAUTH_KEY_ALIAS` and `KYAUTH_KEY_PASSWORD`. F-Droid notes are in
[docs/f-droid.md](docs/f-droid.md).

If you already created the GitHub release, the workflow attaches its verified assets to that
release and keeps its notes and publication status. Existing assets are never overwritten;
an asset-name collision fails publication. The run retains verified APKs, checksums and provenance
as the `release-assets` artifact for seven days, so a publication failure need not lose the build.

The same run builds the `krotriPlay` bundle, signed with that keystore as the Play upload key, and a
second `play` job uploads it to the internal track with `PLAY_SERVICE_ACCOUNT_JSON` (a service
account with Release permission on this app). Promote it to testing or production in Play Console.
Without that secret the job skips the upload with a warning; upload the run's `play-bundle`
artifact by hand.

Google Play re-signs what it installs. KyIdentity servers grade attestation against
`KYIDENTITY_KYAUTH_CERT_SHA256`, so it must list the Play app signing certificate's SHA-256
(Play Console, Test and release → App integrity → App signing) as well as the GitHub release
digest, lowercase hex without colons.

## Documentation and contributing

- [User manual](https://busnes.app/manuals/kyauth-android/) ([Markdown sources](docs/src/introduction.md)) — build and check locally with `mdbook build docs` and `python3 docs/check-links.py`, then open `docs/book/index.html`. The documentation workflow also uploads a `documentation-book` artifact.
- [Verifying releases](docs/VERIFYING-RELEASES.md) — check an APK's signing certificate and build provenance, and rebuild from source.
- [F-Droid](docs/f-droid.md) — F-Droid metadata layout and `fdroiddata` packaging recipe.
- [TLS key-floor evidence](docs/native-tls-evidence.md) — native runtime measurements behind Android's certificate-key minimums.
- [Assurance case](docs/ASSURANCE-CASE.md) — threat model, trust boundaries, and why the security requirements hold.
- [Style guide](STYLE_GUIDE.md) — brand, themes, layout, and visual conventions.
- [AGENTS.md](AGENTS.md) — product and security contract; read before changing behaviour.
- [CONTRIBUTING.md](CONTRIBUTING.md) — contribution workflow, prerequisites, and required checks.
- [SECURITY.md](SECURITY.md) — security model and private vulnerability reporting route.

## License

[MIT](LICENSE.txt)

[![OctoCounts](https://api.octocounts.com/badge/Busnes-app/KyAuth-android/branch/main)](https://octocounts.com/github/Busnes-app/KyAuth-android/tree/main)
