// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

/// The names of the calls a [SignInRequest] may be, beside an application's own.
abstract final class SignInCall {
  /// The first question: what may be used now.
  static const offer = 'offer';

  /// A name and a password.
  static const password = 'password';

  /// A one-time code.
  static const code = 'code';

  /// A recovery code.
  static const recoveryCode = 'recovery_code';

  /// The client certificate the request carries.
  static const certificate = 'certificate';

  /// An access key, which is the account.
  static const accessKey = 'access_key';

  /// The name of an account, with no secret.
  static const account = 'account';

  /// Whoever a proxy in front vouches for.
  static const proxy = 'proxy';

  /// A challenge for a passkey to sign.
  static const passkeyChallenge = 'passkey_challenge';

  /// The passkey's signed answer.
  static const passkey = 'passkey';

  /// Give up the sign-in that waits.
  static const startAgain = 'start_again';
}

/// One request to send.
final class SignInRequest {
  /// A request of [call] carrying [body].
  const SignInRequest(this.call, this.body);

  /// Which call it is: one of [SignInCall], or the application's own.
  final String call;

  /// What it carries, as plain data. Beside what the call takes, `token` is
  /// the waiting sign-in's, when the client holds one:
  ///
  /// | call | keys |
  /// | --- | --- |
  /// | [SignInCall.password] | `name`, when one is given, `password` |
  /// | [SignInCall.code], [SignInCall.recoveryCode] | `code` |
  /// | [SignInCall.accessKey] | `key` |
  /// | [SignInCall.account] | `name` |
  /// | [SignInCall.passkeyChallenge] | `name`, when one is given |
  /// | [SignInCall.passkey] | `response`, and `handle` when the challenge had one |
  ///
  /// The others take nothing. Passwords, codes, keys and the token are secrets:
  /// send them in a body or a header, never in a URL a log keeps.
  final Map<String, Object?> body;

  @override
  String toString() => 'SignInRequest($call)';
}

/// Sends one request to the host and answers the reply as plain data, what the
/// route's JSON decodes to. A refusal the host answers is such a reply, whatever
/// status it comes with. A request that got no answer throws: the network, a
/// status with no reply in it, a reply that could not be decoded.
///
/// Give it a time limit: nothing else ends a request that never answers.
typedef SignInSend = Future<Object?> Function(SignInRequest request);
