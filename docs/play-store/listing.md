# Play Store listing

Plain text: Play does not render Markdown. Limits are 80 characters for the short description and
4,000 for the full one.

## Short description

```text
Push MFA for Krotri Account sign-ins and one-time codes locked to your phone.
```

## Full description

```text
Krotri Auth is the authenticator for Krotri Account, the sign-in service of the Krotri suite. Pair your phone with your Krotri Account once, then approve sign-ins and keep one-time codes on a device that only you can unlock.

Sign-in approvals and app sign-in need a Krotri Account. One-time codes do not: tap Use Krotri Auth without Krotri Account on the first screen. To see sign-in requests in action without a server, tap Try demo, with nothing sent anywhere.

SIGN-IN APPROVALS
• When you sign in to your Krotri Account, Krotri Auth shows the request with the server and account it came from.
• Type the two-digit number shown on your sign-in screen, then confirm with your fingerprint or screen lock. A wrong number counts as a denial.
• Answer a request even while Krotri Auth is locked, with a single prompt.
• Requests come through Firebase or, if you prefer, UnifiedPush with a distributor you choose, such as ntfy. UnifiedPush requests are end-to-end encrypted: the distributor never sees what they say.
• Answers go only to the server this phone is paired with.

ONE-TIME CODES
• Add accounts by scanning a QR code or typing the secret key, with an optional website and notes.
• Codes are generated on the phone and stored in an encrypted vault that opens only with your biometrics, screen lock or, if you set one, Krotri Auth's PIN.
• Tap a code to copy it. The copy is marked sensitive and is cleared when the code expires, if it is still on the clipboard; after you switch apps, when you next return to Krotri Auth.

SIGN IN TO SUITE APPS
Krotri apps such as Krotri Mail can sign you in through Krotri Auth, with one fingerprint per sign-in and no password to type.

BUILT TO STAY LOCKED
• Krotri Auth locks as soon as it leaves the screen, and after a period of inactivity you choose.
• Add an optional PIN as another way to unlock. After five wrong PINs, Krotri Auth erases its data.
• Screenshots and Android backup are blocked, and Krotri Auth connects to your server only over HTTPS.
• No ads and no analytics SDK. Firebase is used only to deliver sign-in requests, and you can switch to UnifiedPush instead.

GOOD TO KNOW
• Your codes have no backup, export or sync, by design: they exist only on this phone. Keep each site's recovery codes somewhere safe, and keep your Krotri Account recovery codes in case you lose the phone.
• Krotri Auth is not a password manager.
• Requires Android 12 or newer and a screen lock (PIN, pattern or password).
• Choose from six theme pairs, in light, dark, or following your system.

Krotri Auth is open source under the MIT license.
```

## Privacy policy

https://busnes.app/privacy.html

## What's new (0.6.0)

```text
• New look: the whole app is set in Space Grotesk, codes are in strong ink, and every tab has an icon and a label.
• Themes are now the six Ky theme pairs (Busnes, Matter, Ocean, Forest, Ky, Nord), each in light, dark or following your system. A theme that no longer exists switches to Busnes.
• Sign-in approval answers only the request it was sent for.
```

## What's new (0.5.0)

```text
• Sign-in requests sent through Firebase are now end-to-end encrypted. A phone paired before this update switches over when it next reconnects or is paired again.
• The sign-in request card shows your account and server, and counts down the time left. Approve turns off when a request expires.
```

## What's new (0.4.2)

```text
First public release.
• Approve Krotri Account sign-ins with a two-digit number and your fingerprint or screen lock.
• One-time codes in an encrypted vault that opens only with your biometrics or screen lock.
• Sign-in requests over Firebase or UnifiedPush.
• Try demo on the first screen shows the app without a server.
```

## Images

The Play Store Krotri icon (`icon.png`, 512×512) and feature graphic (`featureGraphic.png`,
1024×500) live in `store/play/en-US/images/`. F-Droid's Ky listing assets stay in
`fastlane/metadata/android/en-US/images/`.
