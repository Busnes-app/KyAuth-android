# Qualify Krotri Auth for Google Play

Use a dedicated test phone and synthetic accounts. Record the source commit, version
name and code, distribution channel, signing certificate fingerprint, Android version,
phone model, server build and result of each check. Keep account names, pairing codes,
one-time codes and tokens out of the report.

## Before signing

1. Run the [repository checks](../../AGENTS.md#verification) and
   `python3 scripts/release-notes.py`. Confirm the new version code exceeds every
   prior upload in Play Console. Verify the package is `org.kysecurity.authenticator`.
2. Compare the [listing](listing.md), [Data safety draft](data-safety.md) and live
   policy with the release manifest and enabled services. Use the Krotri Play
   screenshot artifact from the candidate commit. Check crops, labels and demo data.
3. Confirm the Firebase project and Play signing certificate with the operator.
   Check the attestation configuration against the certificate on an installed
   Play build. The upload certificate and Play app signing certificate can differ.
4. Use the approved release process: dispatch `.github/workflows/release.yml` on `main` with the `version` input (`concurrency: release`; never push release tags by hand; never use a dispatch for a rehearsal). `release.yml` does not re-run unit tests or lint (those run in `android.yml`):
   - `validate-and-build` verifies `main` ancestry, monotonic `versionCode` / non-decreasing `versionName`, runs `scripts/check-no-binaries.sh` and `scripts/release-notes.py`, builds unsigned `krotriPlay` AAB and all four APKs (`krotriGithub`, `krotriFdroid`, `kyGithub`, `kyFdroid`), checks non-Play Google-free dependencies and absence of cert fixtures, and uploads unsigned artifacts + Play metadata.
   - Read-only `inspect-unsigned` (`permissions: { contents: read }`, no `id-token`, no environment, no repo checkout) runs canonical ZIP validation (accepting local extra fields up to 16 KiB, central-directory extra fields, standard mode bits, and `aapt2 optimize` mixed-case short `res/` names; refusing prepended/trailing bytes, archive/entry comments, gaps, ZIP64, header mismatches, encryption, unsupported methods, unsafe names, Unicode NFC/NFD collisions, case collisions outside `res/`, corrupt CRC/deflate streams, and zip bombs) and inspects all five unsigned artifacts with pinned `aapt2` (`36.0.0`) and SHA-256-pinned Google `bundletool` (`applicationId`, `versionName`, `versionCode`, non-debuggable, single `base` module, exact expected native libs, no fixtures, and manifest `org.kysecurity.release.brand`/`channel` consistency — which catches mislabelled/swapped files, while compromised-dependency protection relies on `gradle/verification-metadata.xml`, commit-pinned Actions, and review) before emitting verified SHA-256 digests.
   - Isolated `sign-and-publish` (`environment: release`, no repo checkout, no `bundletool`/`aapt2`) re-checks `main` ancestry, reads `gradle/release-signing-cert-sha256.txt` at `github.sha` (failing closed when empty), verifies all five inspected digests, checks keystore certificate SHA-256 before signing, signs AAB (`jarsigner -sigfile RELEASE`) and all four APKs (`zipalign -P 16` + `apksigner` v2/v3 only, `--v1-signing-enabled false`, verified at `--min-sdk-version 31`), verifies certificate SHA-256 on every signed file, verifies decompressed-entry equivalence via a single entry point, attests provenance and verifies the bundle locally, retains `release-assets` and `play-bundle` for 7 days, creates `refs/tags/v<version>` via Git Refs API and reads it back, uploads to a draft release (`--verify-tag --draft`), verifies uploaded asset names, `state=uploaded`, sizes, and `sha256:` digests by release ID, and publishes (`draft=false`).
   - `publish-play` uploads the signed bundle to Play internal testing when `PLAY_SERVICE_ACCOUNT_JSON` is set (check the internal track even after a successful job because manual upload is permitted when Play credentials are absent).
   - **Halfway recovery:** a failed release can leave a harmless public provenance record; once `refs/tags/v<version>` exists it is public and **must never be deleted or moved**; never publish a partial draft, fix the underlying failure, and bump `versionCode` + `versionName` on `main`.
   - `scripts/test_release_verify.py` (run in `android.yml`) verifies the byte-identical shared `scripts/release_verify.py` SHA-256, `scripts/release_config.json` + `release.yml` parity, call-site guards, and hostile fixtures.

## On the phone

| Check | Expected result |
| --- | --- |
| Clean install | Auth opens on the welcome screen. Local-only setup works offline. A synthetic TOTP entry added manually matches its reference code across a rollover. Tap Scan, cancel the notice and verify no permission prompt appears. Continue on a second attempt, deny camera access and check manual entry. Grant access, scan a second test QR and repeat with permission already granted. Check both pairing and TOTP. |
| Update in place | Install the previous Play build on a separate test device or profile, add a test code and pair a test account. Update through Play without uninstalling. The code still works, the existing pairing receives requests and the Android account appears as `user@server`. |
| Locked phone | Receive an encrypted FCM request while locked. Check the server and account after unlocking. Test approval, denial, wrong digits and expiry separately. Only the matching request completes. |
| Delivery change | Switch to a test UnifiedPush distributor, reconnect, verify delivery, then switch back to FCM and repeat. A second paired server must keep its own request and device key. |
| Device trust | Check the attestation result against the phone’s hardware capabilities. Test unlocking, cancellation and rotating during a prompt. If app sign-in is enabled, verify the supported Play Mail build can request sign-in and cancellation leaves it signed out. |
| Removal | Unpair one test server. Its registration is revoked and the other server and local codes still work. Test required-factor refusal with a recoverable account. Unpair the last server and confirm local codes remain. |
| Reviewer access | Follow both [review paths](listing.md#app-access-for-play-review) from a fresh install. Confirm the review code pairs only to the demo host. |

Use a test environment with approved test push delivery. The reviewer demo disables
external push and cannot prove delivery. Keep production relays off all throwaway
instances. Report missing coverage explicitly before promoting the internal build.
