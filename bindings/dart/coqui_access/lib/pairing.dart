// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

/// The device's side of signing one device in from another, against a host
/// that uses `coqui_access_kit::pairing`.
///
/// A television asks and shows a code that a signed-in person approves
/// ([Pairing.ask]); a telephone takes an offer read from a QR code and shows a
/// code to compare ([Pairing.take]). Each answers a stream of
/// [PairingState]s. The application sends the requests ([PairingSend]); this
/// library holds no HTTP client and no native code.
library;

export 'src/answers.dart';
export 'src/clock.dart';
export 'src/codes.dart';
export 'src/flow.dart';
export 'src/request.dart';
export 'src/states.dart';
