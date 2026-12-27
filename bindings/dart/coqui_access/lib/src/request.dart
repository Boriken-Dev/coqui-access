// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

/// The requests a device makes, one host route each.
enum PairingCall {
  /// A device asks to be signed in: `Pairings::ask`.
  ask,

  /// A device takes an offer: `Pairings::take`.
  take,

  /// The device asks what became of its request: `Pairings::poll`.
  poll,

  /// The device gives up: `Pairings::cancel`.
  cancel,
}

/// One request to send.
final class PairingRequest {
  /// A request of [call] carrying [body].
  const PairingRequest(this.call, this.body);

  /// Which route it goes to.
  final PairingCall call;

  /// What it carries, as plain data: `{name}` for [PairingCall.ask],
  /// `{offer, name}` for [PairingCall.take] and `{token}` for
  /// [PairingCall.poll] and [PairingCall.cancel]. The token and the offer are
  /// secrets: send them in a body or a header, never in a URL a log keeps.
  final Map<String, Object?> body;

  @override
  String toString() => 'PairingRequest(${call.name})';
}

/// Sends one request to the host's route for it and answers the reply as plain
/// data, what the route's JSON decodes to. A request that failed throws: the
/// network, a status that is no success, a reply that could not be decoded.
///
/// Give it a time limit: nothing else ends a request that never answers.
typedef PairingSend = Future<Object?> Function(PairingRequest request);
