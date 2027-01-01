# Changelog

## 0.6.2.2 — pending

- Trust Krotri Mail's Google Play App Signing certificates and Krotri F-Droid / GitHub Mail builds for
  in-app sign-on (`org.kysecurity.mail`, `org.kysecurity.mail.krotri.fdroid`, `org.kysecurity.mail.github`,
  and `org.kysecurity.mail.ky.github`).
- Verify each consumer app's signing certificate before sharing `org.kysecurity.identity` account visibility.
  If Mail is installed after Auth is already paired, open Auth once so it verifies Mail and grants visibility.

## 0.6.2.1 — 2026-12-27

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
- Android's question about notifications comes right after pairing. Settings says when notifications are off and opens the page to allow them.
- Every account in Settings has "Reconnect sign-in requests". The app also notices at each start if its Firebase address changed.
- The lock screen scrolls and stays above the keyboard. A sign-in request no longer hides the PIN, and one that was already
  answered or has expired leaves the screen when you try to answer it.
- While you type the number of a sign-in request, the keyboard no longer covers "Approve request" and "Deny request".
- If the server does not confirm an unpair, the phone stays paired. You can try again, or remove the pairing from this phone only.
  A wrong clock has its own message, and so does a server that still lists this phone but refuses its key.
- On Android 12 to 14 the PIN keeps working after the phone's screen lock is removed. An existing PIN is updated the next time you
  unlock with it. If you use your fingerprint, the app asks you to set the PIN again.
- The PIN also opens the app on a phone without a screen lock, and the app says that a screen lock should be set.
  It can be switched off only while your fingerprint or screen lock can open the codes too.
- Android's confirmation names the action, the account and the server, also when a suite app signs in.
- If a sign-in request does not fit this phone's clock, the app says so and opens the date and time settings. Before, nothing showed.
- The waiting time after wrong PINs no longer depends on the date and time. After a restart it counts from the start of the phone.
  A wait that runs during this update starts again once.
- Account names in one-time code links keep characters such as `+` and `%`. A link with an unknown algorithm, number of digits or
  interval is refused, because its codes would not work.
- Editing an account shows its secret key only when you ask for it.
- On Android 14 and later only accessibility tools, such as screen readers, can read codes, secret keys, PINs and sign-in requests.
- Other apps' floating windows are hidden while the app is open, and no app data moves to a new phone during setup.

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
