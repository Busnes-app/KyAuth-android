# Changelog

## Unreleased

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

## 0.6.1.1 — pending

- Make portrait screen support optional so Google Play does not exclude devices
  without it. Increase the Android version code to `10`; no account, key or
  stored-data migration is required.
- Attach signed APKs to an existing GitHub release instead of failing after the build.
  Preserve existing assets and retain verified distribution files for seven days when
  publication fails. No application, account, key or stored-data migration.

## 0.6.1 — pending

- Prepare application version `0.6.1` (from `0.6.0`) for the compatible dependency refresh. Rebuild or install the updated application; this version bump requires no additional data, account, key or configuration migration.
