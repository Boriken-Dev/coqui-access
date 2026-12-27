// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

/// Where a device's pairing has got to. No `toString` shows a code, a token or
/// what a host sent.
sealed class PairingState {
  const PairingState();
}

/// Show [code], and the link that carries it.
final class PairingCodeShown extends PairingState {
  /// Show [code] until [until].
  const PairingCodeShown(this.code, this.until);

  /// The code, without dashes: see `formatPairingCode`.
  final String code;

  /// When the code ends, on the device's own clock, from what the host said was
  /// left; `null` when the host said nothing.
  final DateTime? until;

  @override
  String toString() => 'PairingCodeShown(until: $until)';
}

/// Show [compare]: the approving page shows the same when this device took the
/// offer.
final class PairingCompareShown extends PairingState {
  /// Show [compare] until [until].
  const PairingCompareShown(this.compare, this.until);

  /// The comparison code.
  final String compare;

  /// As [PairingCodeShown.until].
  final DateTime? until;

  @override
  String toString() => 'PairingCompareShown(until: $until)';
}

/// The host holds as many requests as it may. The stream asks again after
/// [againIn].
final class PairingFull extends PairingState {
  /// Full for [againIn].
  const PairingFull(this.againIn);

  /// How long until the stream asks again.
  final Duration againIn;

  @override
  String toString() => 'PairingFull(againIn: $againIn)';
}

/// The device is signed in. The stream ends.
final class PairingSignedIn extends PairingState {
  /// Signed in, with [reply] as the host sent it.
  const PairingSignedIn(this.reply);

  /// The host's whole reply to the poll that found the approval, untouched.
  final Map<Object?, Object?> reply;

  @override
  String toString() => 'PairingSignedIn()';
}

/// The person refused. The stream ends; nothing is asked again.
final class PairingDenied extends PairingState {
  /// Refused.
  const PairingDenied();

  @override
  String toString() => 'PairingDenied()';
}

/// A request failed. The stream sends it again after [retryIn], waiting longer
/// each time, up to a minute.
final class PairingFailed extends PairingState {
  /// Failed with [error]; [shown] stays on the screen.
  const PairingFailed(this.error, this.retryIn, this.shown);

  /// What the sender threw, or the [Exception] of a reply that could not be
  /// read. It is the application's own: whether it holds a secret is for the
  /// sender to see to, and `toString` shows its type alone.
  final Object error;

  /// How long until the request is sent again.
  final Duration retryIn;

  /// The [PairingCodeShown] or [PairingCompareShown] that stays on the screen
  /// while its code lasts; `null` when there is none, or its time is over.
  final PairingState? shown;

  @override
  String toString() =>
      'PairingFailed(${error.runtimeType}, retryIn: $retryIn, '
      'shown: ${shown != null})';
}

/// `take` answered nothing: the offer ended, or somebody else may have taken
/// it. Tell the person to refuse it on the page. The stream ends.
final class PairingOfferNotTaken extends PairingState {
  /// Nothing was taken.
  const PairingOfferNotTaken();

  @override
  String toString() => 'PairingOfferNotTaken()';
}

/// A taken offer ended without an approval: its time ran out, or the answer to
/// an approval was lost. An offer is taken once, so the stream ends; scan a new
/// one.
final class PairingEnded extends PairingState {
  /// Ended.
  const PairingEnded();

  @override
  String toString() => 'PairingEnded()';
}
