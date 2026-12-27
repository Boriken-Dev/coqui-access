// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// The shapes `Asking`, `Asked` and `Polled` of `coqui_access_kit::pairing` have
// as guatiao values. Written by hand: the classes `dart run guatiao:kind types`
// writes import `package:guatiao/guatiao.dart`, which is `dart:ffi` on native
// platforms, and depending on guatiao builds its native library with cargo for
// every application.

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

Map<Object?, Object?> _map(Object? data, String what) => data is Map
    ? data
    : throw PairingReplyError('the $what reply is not a map');

String _text(Map<Object?, Object?> map, String key, String what) {
  final value = map[key];
  if (value is String && value.isNotEmpty) return value;
  throw PairingReplyError('the $what reply has no text `$key`');
}

String? _textOrNone(Map<Object?, Object?> map, String key, String what) =>
    map[key] == null ? null : _text(map, key, what);

// A browser's own JSON reader hands a whole number over as a double.
int? _whole(Object? value) =>
    value is num && value.isFinite && value == value.truncateToDouble()
    ? value.toInt()
    : null;

int _number(Map<Object?, Object?> map, String key, String what) =>
    _whole(map[key]) ??
    (throw PairingReplyError('the $what reply has no whole number `$key`'));

/// What the waiting device holds: `Asked`.
final class Asked {
  /// What the waiting device holds.
  const Asked({
    required this.token,
    this.code,
    this.compare,
    required this.ends,
    required this.againS,
    this.leftS,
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
      leftS: map['left_s'] == null ? null : _number(map, 'left_s', what),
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

  /// How many seconds the request still lasts, by the server's clock. Not a
  /// field of `Asked`: the host adds it to the reply, as `ends` less its own
  /// time now. `null` when it does not.
  final int? leftS;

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
        // A length of time is `[seconds, nanoseconds]`.
        final length = map['again_in'];
        if (length is List && length.length == 2) {
          final seconds = _whole(length[0]);
          final nanos = _whole(length[1]);
          if (seconds != null && seconds >= 0 && nanos != null && nanos >= 0) {
            return AskingFull(
              Duration(seconds: seconds, microseconds: nanos ~/ 1000),
            );
          }
        }
        throw PairingReplyError(
          'the ask reply has no length of time `again_in`',
        );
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
  const PolledWaiting({required this.ends, required this.againS});

  /// When the request ends, in Unix seconds by the server's clock.
  final int ends;

  /// How often to ask, in seconds.
  final int againS;

  @override
  String toString() => 'PolledWaiting(ends: $ends, againS: $againS)';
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
