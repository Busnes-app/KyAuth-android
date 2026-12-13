# Getting started

## Choose a build

For a self-hosted server, choose **KyAuth** (`kyauth-v…-github.apk`) on
[GitHub Releases](https://github.com/Busnes-app/KyAuth-android/releases).
For a Krotri Account, choose **Krotri Auth** on Google Play or
`krotri-auth-v…-github.apk` on GitHub.

Google Play supports Firebase or UnifiedPush. GitHub and F-Droid use UnifiedPush.
All builds use ZXing and share one app ID. Only one can be installed at a time.
The GitHub APKs share a signing key. Google Play uses a different one.
Stay on your current channel for updates. Before switching signers, arrange
recovery for your one-time codes. You will need to uninstall and pair again.

## Pair

Before each scan, read **Scan a QR code?** and choose **Continue** only for a code
you trust. Android may then ask for camera permission. **Cancel** leaves the camera
closed. ZXing reads the code on your phone without saving or sending camera images.

1. Set a secure Android screen lock.
2. For GitHub and F-Droid builds, install a UnifiedPush distributor before pairing.
3. In your Krotri Account, start a new device pairing.
4. In Krotri Auth, scan the QR code within 90 seconds, or choose **Enter code manually**.
5. Confirm with your fingerprint and test a sign-in request.

Keep another sign-in method and each service's recovery codes. TOTP secrets have no backup, export or sync.
