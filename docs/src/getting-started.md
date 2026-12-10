# Getting started

## Choose a build

Google Play builds support Firebase or UnifiedPush; GitHub and F-Droid builds carry no Google code and use UnifiedPush with a built-in QR scanner. All Krotri Auth and KyAuth builds share one app ID and have different signing keys. Switching signer requires uninstalling and pairing again, so arrange TOTP recovery first.

## Pair

1. Set a secure Android screen lock.
2. For GitHub and F-Droid builds, install a UnifiedPush distributor before pairing.
3. In your Krotri Account, start a new device pairing.
4. In Krotri Auth, scan the QR code within 90 seconds, or enter the server URL and token manually.
5. Confirm with your fingerprint and test a sign-in request.

Keep another sign-in method and each service's recovery codes. TOTP secrets have no backup, export or sync.
