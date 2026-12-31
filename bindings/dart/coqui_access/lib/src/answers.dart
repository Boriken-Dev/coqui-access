// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// The shapes `Asking`, `Asked`, `Polled`, `Offered`, `Request` and `Lookup` of
// `coqui_access_kit::pairing` have as guatiao values. Written by hand: the classes `dart run guatiao:kind types`
// writes import `package:guatiao/guatiao.dart`, which is `dart:ffi` on native
// platforms, and depending on guatiao builds its native library with cargo for
// every application.

import 'data.dart';

/// A reply that does not have the shape its route answers. Names the field and
/// never holds what it carried.
final class PairingReplyError implements Exception {
  /// What is wrong, naming the field.
  PairingReplyError(this.message);

  /// What is wrong.
  final String message;

  @override
  String toString() => 'PairingReplyError: $message';
}

Map<Object?, Object?> _map(Object? data, String what) =>
    mapOf(data, what, PairingReplyError.new);

String _text(Map<Object?, Object?> map, String key, String what) =>
    textOf(map, key, what, PairingReplyError.new);

String? _textOrNone(Map<Object?, Object?> map, String key, String what) =>
    map[key] == null ? null : _text(map, key, what);

int _number(Map<Object?, Object?> map, String key, String what) =>
    wholeNumber(map[key]) ??
    (throw PairingReplyError('the $what reply has no whole number `$key`'));

/// A length of time, which is `[seconds, nanoseconds]`.
Duration _length(Map<Object?, Object?> map, String key, String what) {
  final length = map[key];
  if (length is List && length.length == 2) {
    final seconds = wholeNumber(length[0]);
    final nanos = wholeNumber(length[1]);
    if (seconds != null && seconds >= 0 && nanos != null && nanos >= 0) {
      return Duration(seconds: seconds, microseconds: nanos ~/ 1000);
    }
  }
  throw PairingReplyError('the $what reply has no length of time `$key`');
}

/// What the waiting device holds: `Asked`.
final class Asked {
  /// What the waiting device holds.
  const Asked({
    required this.token,
    this.code,
    this.compare,
    required this.ends,
    required this.againS,
    required this.leftS,
  });

  /// Reads a route's `Asked`; [what] names the route in a refusal.
  factory Asked.fromData(Object? data, [String what = 'ask']) {
    final map = _map(data, what);
    return Asked(
      token: _text(map, 'token', what),
      code: _textOrNone(map, 'code', what),
      compare: _textOrNone(map, 'compare', what),
      ends: _number(map, 'ends', what),
      againS: _number(map, 'again_s', what),
      leftS: _number(map, 'left_s', what),
    );
  }

  /// The device's alone, never shown: it fetches the approval with it.
  final String token;

  /// What the device shows; `null` for a device that took an offer.
  final String? code;

  /// What a device that took an offer shows, for the person to compare with
  /// the approving page; `null` for a device that asked.
  final String? compare;

  /// When the request ends, in Unix seconds by the server's clock. Never
  /// compare it with the device's clock: see [leftS].
  final int ends;

  /// How often to ask, in seconds.
  final int againS;

  /// How many seconds the request lasts from when the host answered, by the
  /// server's clock. The device's clock may be wrong, so it counts from this.
  final int leftS;

  @override
  String toString() => 'Asked(ends: $ends, againS: $againS, leftS: $leftS)';
}

/// What `ask` answers: `Asking`.
sealed class Asking {
  const Asking();

  /// Reads the `ask` route's reply.
  factory Asking.fromData(Object? data) {
    final map = _map(data, 'ask');
    switch (map['kind']) {
      case 'asked':
        return AskingAsked(Asked.fromData(map));
      case 'full':
        return AskingFull(_length(map, 'again_in', 'ask'));
      default:
        throw PairingReplyError('the ask reply is of no known `kind`');
    }
  }
}

/// The request waits.
final class AskingAsked extends Asking {
  /// The request waits, as [asked] holds it.
  const AskingAsked(this.asked);

  /// What the device holds.
  final Asked asked;

  @override
  String toString() => 'AskingAsked($asked)';
}

/// Nothing that waits may be pushed out yet.
final class AskingFull extends Asking {
  /// Asking again may work after [againIn].
  const AskingFull(this.againIn);

  /// How long until asking again may work.
  final Duration againIn;

  @override
  String toString() => 'AskingFull($againIn)';
}

/// What `poll` answers: `Polled`, as a host's route hands it on.
sealed class Polled {
  const Polled();

  /// Reads the `poll` route's reply.
  factory Polled.fromData(Object? data) {
    final map = _map(data, 'poll');
    return switch (map['kind']) {
      'waiting' => PolledWaiting(
        ends: _number(map, 'ends', 'poll'),
        againS: _number(map, 'again_s', 'poll'),
        leftS: _number(map, 'left_s', 'poll'),
      ),
      'approved' => PolledApproved(map),
      'denied' => const PolledDenied(),
      'gone' => const PolledGone(),
      _ => throw PairingReplyError('the poll reply is of no known `kind`'),
    };
  }
}

/// Ask again.
final class PolledWaiting extends Polled {
  /// The request still waits.
  const PolledWaiting({
    required this.ends,
    required this.againS,
    required this.leftS,
  });

  /// When the request ends, in Unix seconds by the server's clock. Never
  /// compare it with the device's clock: see [leftS].
  final int ends;

  /// How often to ask, in seconds.
  final int againS;

  /// How many seconds the request lasts from when the host answered, by the
  /// server's clock. The device's clock may be wrong, so it counts from this.
  final int leftS;

  @override
  String toString() =>
      'PolledWaiting(ends: $ends, againS: $againS, leftS: $leftS)';
}

/// Approved.
final class PolledApproved extends Polled {
  /// Approved, with [reply] as the host sent it.
  const PolledApproved(this.reply);

  /// The whole reply, untouched: `kind` and what the host sends beside it, such
  /// as its own session. A host never hands a device `Approved` itself.
  final Map<Object?, Object?> reply;

  @override
  String toString() => 'PolledApproved()';
}

/// Denied.
final class PolledDenied extends Polled {
  /// Denied.
  const PolledDenied();

  @override
  String toString() => 'PolledDenied()';
}

/// Unknown, ended, cancelled or already fetched.
final class PolledGone extends Polled {
  /// Nothing waits under this token.
  const PolledGone();

  @override
  String toString() => 'PolledGone()';
}

/// What a signed-in person shows for a device to take: `Offered`.
final class Offered {
  /// What a signed-in person shows for a device to take.
  const Offered({
    required this.id,
    required this.offer,
    required this.ends,
    required this.leftS,
  });

  /// Reads the `offer` route's reply.
  factory Offered.fromData(Object? data) {
    final map = _map(data, 'offer');
    return Offered(
      id: _text(map, 'id', 'offer'),
      offer: _text(map, 'offer', 'offer'),
      ends: _number(map, 'ends', 'offer'),
      leftS: _number(map, 'left_s', 'offer'),
    );
  }

  /// Names the request, for the `request` route.
  final String id;

  /// What the QR code carries: a secret until the offer ends.
  final String offer;

  /// When the offer ends, in Unix seconds by the server's clock. Never compare
  /// it with the page's clock: see [leftS].
  final int ends;

  /// How many seconds the offer lasts from when the host answered.
  final int leftS;

  @override
  String toString() => 'Offered(ends: $ends, leftS: $leftS)';
}

/// Where a request has got to: `State`.
enum RequestState {
  /// Nobody approved or denied it yet.
  waiting,

  /// Approved, and the device has not fetched the approval.
  approved,

  /// The device fetched the approval, and the host has not said it signed in.
  fetched,

  /// The host said the device signed in.
  signedIn,

  /// Denied, or whoever approved no longer stood when the device fetched.
  denied,

  /// Its time is over before the device fetched an approval, or the device
  /// cancelled it.
  ended,
}

const _stateWords = {
  RequestState.waiting: 'waiting',
  RequestState.approved: 'approved',
  RequestState.fetched: 'fetched',
  RequestState.signedIn: 'signed_in',
  RequestState.denied: 'denied',
  RequestState.ended: 'ended',
};

/// A request as a signed-in person sees it: `Request`.
final class ShownRequest {
  /// A request as a signed-in person sees it.
  const ShownRequest({
    required this.id,
    required this.device,
    this.address,
    this.code,
    this.compare,
    required this.made,
    required this.ends,
    required this.leftS,
    required this.state,
  });

  /// Reads a route's `Request`; [what] names the route in a refusal.
  factory ShownRequest.fromData(Object? data, [String what = 'request']) {
    final map = _map(data, what);
    final device = map['device'];
    if (device is! String) {
      throw PairingReplyError('the $what reply has no text `device`');
    }
    return ShownRequest(
      id: _text(map, 'id', what),
      device: device,
      address: _textOrNone(map, 'address', what),
      code: _textOrNone(map, 'code', what),
      compare: _textOrNone(map, 'compare', what),
      made: _number(map, 'made', what),
      ends: _number(map, 'ends', what),
      leftS: _number(map, 'left_s', what),
      state: _stateWords.entries
          .firstWhere(
            (word) => word.value == map['state'],
            orElse: () => throw PairingReplyError(
              'the $what reply is of no known `state`',
            ),
          )
          .key,
    );
  }

  /// Names the request; opens nothing on its own.
  final String id;

  /// The device's name, as it says of itself; empty while nobody has taken an
  /// offer.
  final String device;

  /// The address the device asked from, when the host knows it.
  final String? address;

  /// The code that was typed, from `find` only: ask whether the device shows it.
  final String? code;

  /// The comparison code of the device that took an offer: ask whether the
  /// device shows the same.
  final String? compare;

  /// When it was made, in Unix seconds by the server's clock.
  final int made;

  /// When it ends, in Unix seconds by the server's clock. Never compare it with
  /// the page's clock: see [leftS].
  final int ends;

  /// How many seconds were left when the host answered.
  final int leftS;

  /// Where it had got to when the host answered.
  final RequestState state;

  /// The request as plain data, the body of `approve` and `deny`: what the host
  /// reads back as `Request`, and refuses for any other device.
  Map<String, Object?> get data => {
    'id': id,
    'device': device,
    'address': ?address,
    'code': ?code,
    'compare': ?compare,
    'made': made,
    'ends': ends,
    'left_s': leftS,
    'state': _stateWords[state],
  };

  @override
  String toString() =>
      'ShownRequest(${state.name}, ends: $ends, leftS: $leftS)';
}

/// What `find` answers: `Lookup`.
sealed class Lookup {
  const Lookup();

  /// Reads the `find` route's reply.
  factory Lookup.fromData(Object? data) {
    final map = _map(data, 'find');
    return switch (map['kind']) {
      'found' => LookupFound(ShownRequest.fromData(map, 'find')),
      'not_found' => const LookupNotFound(),
      'refused' => LookupRefused(_length(map, 'clears_in', 'find')),
      _ => throw PairingReplyError('the find reply is of no known `kind`'),
    };
  }
}

/// The request this code stands for.
final class LookupFound extends Lookup {
  /// The code stands for [request].
  const LookupFound(this.request);

  /// The request.
  final ShownRequest request;

  @override
  String toString() => 'LookupFound($request)';
}

/// A wrong code and an ended one alike.
final class LookupNotFound extends Lookup {
  /// Nothing under this code.
  const LookupNotFound();

  @override
  String toString() => 'LookupNotFound()';
}

/// Too many wrong codes from this person or this address.
final class LookupRefused extends Lookup {
  /// No code is looked at for [clearsIn].
  const LookupRefused(this.clearsIn);

  /// How long until a code is looked at again.
  final Duration clearsIn;

  @override
  String toString() => 'LookupRefused($clearsIn)';
}
