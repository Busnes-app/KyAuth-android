# Changelog

## 0.6.2.1 — pending

- Place "Add server" inside the account card in Settings and open each brand's own privacy policy from About (`krotri.com/privacy.html` in Krotri Auth, `busnes.app/privacy.html` in KyAuth).
- Refresh Gradle and build dependencies and increase the Android version code to `12`. No account, key or stored-data migration is required.
- Pairing again with a server you already use keeps the old pairing until the new one is saved. A failed attempt no longer unpairs this phone.
- If the server's answer to a pairing gets lost, the app asks once more with the same key. If the outcome is still unclear, it keeps
  the old and the new pairing, also after a restart, and shows "Not confirmed yet". "Check again", or answering a sign-in request,
  finds out which one the server uses. Each key asked needs one more fingerprint or screen lock prompt.
  Downgrading after pairing again may require another pairing.
- The pairing question names the server with its port, and says which account a repeated pairing replaces.
  If that is another person's, it also says that they need another factor or a recovery code first.
- A suite app's sign-in is refused if this phone was paired with another account after the app asked.
- If this phone's device key is missing, answering a request says to pair again. It no longer creates a key the server doesn't know.
  If Android can't read the key just then, the app says to try again and keeps the pairing.
- The pairing question shows the user ID, and the server must confirm the account shown.

## 0.6.2 — 2026-12-14

- Every build scans QR codes locally with ZXing. Read the notice before granting
  camera access or use manual entry. Play users will see a new camera permission.

- GitHub releases offer separate **KyAuth** and **Krotri Auth** downloads.
  Choose KyAuth for self-hosted servers or Krotri Auth for a Krotri Account.
  Play and Krotri’s F-Droid build use **Auth** on the home screen.
  The main F-Droid build keeps the KyAuth name.
  All channels retain the package ID and account type. Update through the same channel
  to keep your data. Uninstalling erases your one-time codes.
- Pair more than one server from Settings. Each has its own device key, sign-in requests,
  push settings and Unpair action. Removing one pairing leaves the others in place.
- On first launch your existing pairing, device key and push settings migrate automatically.
  Android sign-in accounts now appear as `user@server`. Other apps may ask you to choose
  the account again. Older versions cannot read the new pairing list. Downgrading may
  require pairing again.
- Try demo includes the lock screen. Krotri builds also accept store-review codes under
  **Enter code manually** for the isolated demo server.

- Stabilize the two-window lock test by finishing the first window’s stop transition before its simulated unlock. Production locking and the existing lock assertions are unchanged.

- Refresh Android Gradle Plugin to `9.5.3` and Gradle to `9.9.3`, verifying the wrapper archive with its official SHA-256. Replace deprecated Gradle source-directory and configuration APIs without changing flavor or fixture scope. Increase the Android version code to `11`. The dependency update requires no additional migration; the already merged pairing-storage upgrade and downgrade behavior is described above.

## 0.6.1.1 — 2026-11-17

- Make portrait screen support optional so Google Play does not exclude devices
  without it. Increase the Android version code to `10`; no account, key or
  stored-data migration is required.
- Attach signed APKs to an existing GitHub release instead of failing after the build.
  Preserve existing assets and retain verified distribution files for seven days when
  publication fails. No application, account, key or stored-data migration.

## 0.6.1 — 2026-11-17

- Prepare application version `0.6.1` (from `0.6.0`) for the compatible dependency refresh. Rebuild or install the updated application; this version bump requires no additional data, account, key or configuration migration.
