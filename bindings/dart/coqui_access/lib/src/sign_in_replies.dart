// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// The shapes `SignInReply` and `PasskeyChallenge` of `coqui_access_signin` have
// as guatiao values. Written by hand, for the reason `answers.dart` gives.

import 'data.dart';

/// A reply that does not have the shape a sign-in answers. Names the field and
/// never holds what it carried. It says nothing of the sign-in: it is neither a
/// refusal nor a success.
final class SignInReplyError implements Exception {
  /// What is wrong, naming the field.
  SignInReplyError(this.message);

  /// What is wrong.
  final String message;

  @override
  String toString() => 'SignInReplyError: $message';
}

const _what = 'sign-in';

/// What a request for a passkey challenge answers: a [SignInChallenge], or the
/// [SignInReply] that came instead of one.
sealed class SignInPasskeyReply {
  const SignInPasskeyReply();
}

/// What a host answers to the first question of a sign-in and to every step.
sealed class SignInReply extends SignInPasskeyReply {
  const SignInReply();

  /// Reads a reply. Throws [SignInReplyError] for one that is no answer.
  factory SignInReply.fromData(Object? data) {
    final map = mapOf(data, _what, SignInReplyError.new);
    switch (map['kind']) {
      case 'done':
        return SignInReplyDone(map);
      case 'more':
        final methods = map['methods'];
        if (methods is! List || methods.any((m) => m is! String)) {
          throw SignInReplyError('the $_what reply has no list `methods`');
        }
        if (map['token'] != null) {
          textOf(map, 'token', _what, SignInReplyError.new);
        }
        final setup = map['setup'];
        if (setup is! String?) {
          throw SignInReplyError('the $_what reply has no text `setup`');
        }
        return SignInReplyMore(
          methods: List.unmodifiable([for (final m in methods) m as String]),
          next: _flag(map, 'next') ?? false,
          endsInS: _seconds(map, 'ends_in_s'),
          setup: setup,
          certificate: _flag(map, 'certificate'),
        );
      case 'refused':
        final reason = map['reason'];
        if (reason is! String) {
          throw SignInReplyError('the $_what reply has no text `reason`');
        }
        return SignInReplyRefused(
          reason,
          ended: _flag(map, 'ended') ?? false,
          againInS: _seconds(map, 'again_in_s'),
        );
      default:
        throw SignInReplyError('the $_what reply is of no known `kind`');
    }
  }
}

bool? _flag(Map<Object?, Object?> map, String key) {
  final value = map[key];
  if (value is bool?) return value;
  throw SignInReplyError('the $_what reply has no true or false `$key`');
}

int? _seconds(Map<Object?, Object?> map, String key) {
  if (map[key] == null) return null;
  final seconds = wholeNumber(map[key]);
  if (seconds != null && seconds >= 0) return seconds;
  throw SignInReplyError('the $_what reply has no seconds `$key`');
}

/// Signed in; also the answer to the first question when somebody already is.
final class SignInReplyDone extends SignInReply {
  /// Signed in, with [reply] as the host sent it.
  const SignInReplyDone(this.reply);

  /// The whole reply, untouched.
  final Map<Object?, Object?> reply;

  /// What the host sends with it, such as its own session or a ticket, as it
  /// was decoded; `null` when there is none.
  Object? get data => reply['data'];

  @override
  String toString() => 'SignInReplyDone()';
}

/// The sign-in goes on with what is offered.
final class SignInReplyMore extends SignInReply {
  /// The sign-in goes on with [methods].
  const SignInReplyMore({
    required this.methods,
    this.next = false,
    this.endsInS,
    this.setup,
    this.certificate,
  });

  /// The method ids to offer, in the host's order. One this application does
  /// not know is here as it was sent.
  final List<String> methods;

  /// A sign-in waits for this step; `false`: a sign-in begins.
  final bool next;

  /// How many seconds a waiting sign-in lasts from when the host answered;
  /// `null` when it says none.
  final int? endsInS;

  /// The step needs a factor this person has not set up: `allowed` when they
  /// may set it up now, `administrator` when somebody else must.
  final String? setup;

  /// Whether the request carried a certificate, where the host can tell.
  final bool? certificate;

  @override
  String toString() =>
      'SignInReplyMore(methods: $methods, next: $next, endsInS: $endsInS, '
      'setup: $setup, certificate: $certificate)';
}

/// Not accepted, or not now.
final class SignInReplyRefused extends SignInReply {
  /// Refused for [reason].
  const SignInReplyRefused(this.reason, {this.ended = false, this.againInS});

  /// Why: a word a program compares, such as `failed`, `ended`, `unavailable`,
  /// `too_many_attempts` or the host's own.
  final String reason;

  /// The waiting sign-in went with it: the next step begins again.
  final bool ended;

  /// How many seconds to wait before trying again; `null` when the host says
  /// none.
  final int? againInS;

  @override
  String toString() =>
      'SignInReplyRefused($reason, ended: $ended, againInS: $againInS)';
}

/// What a passkey signs: WebAuthn's request options.
final class SignInChallenge extends SignInPasskeyReply {
  /// The challenge [options], with [handle] to send back.
  const SignInChallenge(this.options, {this.handle});

  /// Reads a reply to a request for a challenge.
  factory SignInChallenge.fromData(Object? data) {
    final map = mapOf(data, _what, SignInReplyError.new);
    return SignInChallenge(
      textOf(map, 'options', _what, SignInReplyError.new),
      handle: map['handle'] == null
          ? null
          : textOf(map, 'handle', _what, SignInReplyError.new),
    );
  }

  /// The options as WebAuthn's JSON text, whole and unread: what
  /// `PublicKeyCredential.parseRequestOptionsFromJSON` takes once decoded.
  ///
  /// A browser holds their `rpId` to the page's site. An application with no
  /// page does it itself: the host it sent the request to, or a domain that
  /// host is under (that host when they name none), with that host's address as
  /// the origin.
  final String options;

  /// What the host wants back with the answer; `null` when nothing.
  final String? handle;

  @override
  String toString() => 'SignInChallenge()';
}
