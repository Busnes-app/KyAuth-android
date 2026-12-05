# Changelog

## Unreleased

- Krotri (Play) builds show "Krotri, built on Ky Technologies." as the operator line in the
  sign-in footer and About (was "Krotri is operated by busnes.app LLC. Built on Ky Technologies.").
  Krotri is a registered d/b/a; ky-ui 0.19.1. F-Droid and GitHub builds are unchanged.

- Krotri (Play) builds accept `KR-` store-review codes in **Enter code manually** (exchanged only
  against the compiled-in demo review endpoint and verified against the demo origin), let **Try
  demo** reach the lock screen as well as Vault and Settings, and capture a phone/tablet light/dark
  screen gallery in CI. F-Droid and GitHub builds are unchanged.

- Krotri (Play) builds show the Krotri Auth mark inside the app (the sign-in hero), matching
  the Krotri launcher icon. F-Droid and GitHub builds keep the Ky mark.

- Pair with more than one KyIdentity server. Settings lists every paired server, each with its
  own Unpair and status, and **Add server** pairs another. Sign-in requests from any server show
  on Vault with their server's name, and unpairing one server leaves the others paired.

- The app is now Krotri Auth: **Auth** under the icon, **Krotri Auth** in the app, its
  prompts and notifications, the store listing and the manual; the sign-in server is named
  **Krotri Account**, also in Settings, Accounts. The names come from ky-ui's
  `brand-build.json` (`app/brand-build.json`). The application ID, account type, Keystore
  aliases, notification channel IDs and stored data are unchanged, so nothing needs re-pairing.

- Groundwork for pairing with more than one KyIdentity server. Pairings are stored as a list;
  the existing pairing migrates automatically on first start and keeps its device key, so no
  re-pair is needed. Each new pairing gets its own device signing key and a device identifier
  unique to its server. KyAuth still pairs with one server at a time. Downgrading after this
  release shows KyAuth as unpaired; pair again.
- Suite app sign-in: each paired server with sign-in enabled gets its own Android account, named
  `user@server` (for example `alice@id.example.com`). The existing account is renamed to this
  form; apps such as KyPost may ask you to choose the account once.
- Sign-in requests are kept per pairing: each pairing has its own Firebase push keys, its own
  UnifiedPush endpoint and its own pending request, and a request is answered only by the pairing
  it came to. Existing push settings migrate on first start.

## 0.6.2 — pending

- Stabilize the two-window lock test by finishing the first window’s stop transition before its simulated unlock. Production locking and the existing lock assertions are unchanged.

- Refresh Android Gradle Plugin to `9.5.3` and Gradle to `9.9.3`, verifying the wrapper archive with its official SHA-256. Replace deprecated Gradle source-directory and configuration APIs without changing flavor or fixture scope. Increase the Android version code to `11`. The dependency update requires no additional migration; the already merged pairing-storage upgrade and downgrade behavior is described above.

## 0.6.1.1 — pending

- Make portrait screen support optional so Google Play does not exclude devices
  without it. Increase the Android version code to `10`; no account, key or
  stored-data migration is required.
- Attach signed APKs to an existing GitHub release instead of failing after the build.
  Preserve existing assets and retain verified distribution files for seven days when
  publication fails. No application, account, key or stored-data migration.

## 0.6.1 — pending

- Prepare application version `0.6.1` (from `0.6.0`) for the compatible dependency refresh. Rebuild or install the updated application; this version bump requires no additional data, account, key or configuration migration.
