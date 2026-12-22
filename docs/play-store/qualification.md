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
4. Use the approved release process: dispatch `.github/workflows/release.yml` on `main` with the `version` input (never push release tags by hand; never use a dispatch for a rehearsal). `release.yml` does not re-run unit tests or lint (those run in `android.yml`); it builds all five unsigned artifacts, inspects them in read-only `inspect-unsigned`, and signs/attests/tags/publishes in isolated `environment: release` (pinning the certificate SHA-256 in `gradle/release-signing-cert-sha256.txt`), followed by `publish-play` to Play internal testing. Check the internal track even after a successful job because `publish-play` permits manual upload when Play credentials are absent.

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
