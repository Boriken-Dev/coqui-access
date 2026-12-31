# Changelog

All notable changes to this package will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- Documented when to call `startAgain()` after abandoning a sign-in request. Wait for a call that could sign
  the person in to finish, and skip this cleanup for `offer()` and `passkeyChallenge()`.

### Added

- **The client's side of signing in** (`package:coqui_access/sign_in.dart`), for a host that answers as
  `coqui_access_signin::SignInReply`. `SignInClient` makes the calls (password, code, recovery code,
  certificate, access key, account, proxy, passkey, start again, and the application's own), reads each
  answer as done, more or refused, and keeps the waiting sign-in's token. The application gives the
  function that sends a request.
- **The device's side of pairing** (`package:coqui_access/pairing.dart`), for a host built on
  `coqui_access_kit::pairing`. `Pairing.ask` shows a code and follows it to signed in or
  refused; `Pairing.take` takes a scanned offer and shows the code to compare. The application
  gives the function that sends a request. `formatPairingCode`, `pairingLink`,
  `pairingOfferLink` and `readPairingLink` for the screen and the QR code. `Asked.leftS` and
  `PolledWaiting.leftS` are the host's `left_s`, the seconds left when it answered. Plain Dart
  with no dependency.
- **The approving person's side of pairing** (same library). `PairingApprover.find` looks up a
  device's code and `PairingApprover.offer` makes an offer to show; both follow the request from
  who asks to signed in, denied or ended. `approve` and `deny` answer for the request the person
  was shown. `Offered`, `ShownRequest` and `Lookup` read the host's replies.
