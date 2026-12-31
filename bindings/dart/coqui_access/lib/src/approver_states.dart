// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import 'answers.dart';

/// Where a request has got to, on the signed-in person's page. No `toString`
/// shows an offer, a code or what a device says of itself.
sealed class PairingApproverState {
  const PairingApproverState();
}

/// Show [offer] as a QR code, `pairingOfferLink`, until a device takes it.
final class PairingOfferShown extends PairingApproverState {
  /// Show [offer] until [until].
  const PairingOfferShown(this.offer, this.until);

  /// The offer: a secret until it ends.
  final String offer;

  /// When the offer ends, on the page's own clock, counted from what the host
  /// said was left.
  final DateTime until;

  @override
  String toString() => 'PairingOfferShown(until: $until)';
}

/// A device waits for the person's answer: show [ShownRequest.device],
/// [ShownRequest.address] and [ShownRequest.code] or [ShownRequest.compare],
/// and ask whether the device shows the same. Pass this [request] to
/// `approve` or `deny`.
final class PairingDeviceShown extends PairingApproverState {
  /// Ask about [request] until [until].
  const PairingDeviceShown(this.request, this.until);

  /// The request the person is shown.
  final ShownRequest request;

  /// As [PairingOfferShown.until].
  final DateTime until;

  @override
  String toString() => 'PairingDeviceShown(until: $until)';
}

/// Approved; the device has not fetched the approval yet.
final class PairingApproved extends PairingApproverState {
  /// [request] is approved.
  const PairingApproved(this.request);

  /// The request as the host answered it.
  final ShownRequest request;

  @override
  String toString() => 'PairingApproved()';
}

/// The device has the approval; the host has not said it signed in. The last
/// state when the host never says so.
final class PairingFetched extends PairingApproverState {
  /// [request] was fetched.
  const PairingFetched(this.request);

  /// The request as the host answered it.
  final ShownRequest request;

  @override
  String toString() => 'PairingFetched()';
}

/// The device signed in. The stream ends.
final class PairingDeviceSignedIn extends PairingApproverState {
  /// The device of [request] signed in.
  const PairingDeviceSignedIn(this.request);

  /// The request as the host answered it.
  final ShownRequest request;

  @override
  String toString() => 'PairingDeviceSignedIn()';
}

/// Denied, or whoever approved no longer stood. The stream ends.
final class PairingRequestDenied extends PairingApproverState {
  /// [request] is denied.
  const PairingRequestDenied(this.request);

  /// The request as the host answered it.
  final ShownRequest request;

  @override
  String toString() => 'PairingRequestDenied()';
}

/// The request's time is over, or it is gone, before the device was seen to
/// fetch an approval. The stream ends; an offer is not made again by itself.
final class PairingRequestEnded extends PairingApproverState {
  /// Ended.
  const PairingRequestEnded();

  @override
  String toString() => 'PairingRequestEnded()';
}

/// The code was wrong, or its request has ended. The stream ends.
final class PairingNotFound extends PairingApproverState {
  /// Nothing under this code.
  const PairingNotFound();

  @override
  String toString() => 'PairingNotFound()';
}

/// Too many wrong codes: none is looked at for [againIn]. The stream ends.
final class PairingLookupRefused extends PairingApproverState {
  /// Refused for [againIn].
  const PairingLookupRefused(this.againIn);

  /// How long until a code is looked at again.
  final Duration againIn;

  @override
  String toString() => 'PairingLookupRefused(againIn: $againIn)';
}

/// A request failed. The stream sends it again after [retryIn], waiting longer
/// each time, up to a minute and never past the request's end.
final class PairingApproverFailed extends PairingApproverState {
  /// Failed with [error]; [shown] stays on the screen.
  const PairingApproverFailed(this.error, this.retryIn, this.shown);

  /// What the sender threw, such as its own error for a person who is not
  /// signed in, or the [Exception] of a reply that could not be read.
  /// `toString` shows its type alone.
  final Object error;

  /// How long until the request is sent again.
  final Duration retryIn;

  /// The state that stays on the screen while its request lasts, `null` when
  /// there is none.
  final PairingApproverState? shown;

  @override
  String toString() =>
      'PairingApproverFailed(${error.runtimeType}, retryIn: $retryIn, '
      'shown: ${shown != null})';
}
