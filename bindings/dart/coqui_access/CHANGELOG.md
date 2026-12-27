# Changelog

All notable changes to this package will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- **The device's side of pairing** (`package:coqui_access/pairing.dart`), for a host built on
  `coqui_access_kit::pairing`. `Pairing.ask` shows a code and follows it to signed in or
  refused; `Pairing.take` takes a scanned offer and shows the code to compare. The application
  gives the function that sends a request. `formatPairingCode`, `pairingLink`,
  `pairingOfferLink` and `readPairingLink` for the screen and the QR code. Plain Dart with no
  dependency.
