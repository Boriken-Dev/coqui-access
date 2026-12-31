// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

/// Signing one device in from another, against a host that uses
/// `coqui_access_kit::pairing`.
///
/// The device's side is [Pairing]: a television asks and shows a code that a
/// signed-in person approves ([Pairing.ask]); a telephone takes an offer read
/// from a QR code and shows a code to compare ([Pairing.take]). Each answers a
/// stream of [PairingState]s.
///
/// The signed-in person's side is [PairingApprover]: it looks up a typed code
/// ([PairingApprover.find]) or makes an offer ([PairingApprover.offer]),
/// approves or denies, and follows the request as a stream of
/// [PairingApproverState]s.
///
/// The application sends the requests ([PairingSend], [PairingApproverSend]);
/// this library holds no HTTP client, no native code and nothing that is drawn.
library;

export 'src/answers.dart';
export 'src/approver.dart';
export 'src/approver_states.dart';
export 'src/clock.dart';
export 'src/codes.dart';
export 'src/flow.dart';
export 'src/request.dart';
export 'src/states.dart';
