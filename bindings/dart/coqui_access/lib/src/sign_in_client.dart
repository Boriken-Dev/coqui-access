// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import 'sign_in_replies.dart';
import 'sign_in_request.dart';

/// One person's way through signing in to one host.
///
/// The waiting sign-in's token, when the host gives one, is kept here in memory
/// alone and sent with every request until the sign-in is done, has ended or is
/// started again. A host that keeps it itself, as in a cookie, gives none.
///
/// Every call answers a [SignInReply]; a refusal is one, not an error. A call
/// throws what the sender threw when a request got no answer, and
/// [SignInReplyError] when the answer cannot be read; the token is kept in both
/// cases, and neither is a sign-in.
final class SignInClient {
  /// A client that sends through [send].
  SignInClient({required SignInSend send}) : _send = send;

  final SignInSend _send;
  String? _token;

  // Goes up when the token is dropped: an answer to a request sent before then
  // says nothing of the token any more.
  var _turn = 0;

  /// Asks what may be used now. Somebody signed in already is
  /// [SignInReplyDone].
  Future<SignInReply> offer() => step(SignInCall.offer);

  /// Signs in with a name and a password; [account] is `null` for the password
  /// of a sign-in that waits, whose person the host knows.
  Future<SignInReply> password(String? account, String password) =>
      step(SignInCall.password, {'name': ?account, 'password': password});

  /// Sends a one-time code for the sign-in that waits.
  Future<SignInReply> code(String code) =>
      step(SignInCall.code, {'code': code});

  /// Sends a recovery code for the sign-in that waits.
  Future<SignInReply> recoveryCode(String code) =>
      step(SignInCall.recoveryCode, {'code': code});

  /// Signs in with the client certificate the request carries.
  Future<SignInReply> certificate() => step(SignInCall.certificate);

  /// Signs in with an access key.
  Future<SignInReply> accessKey(String key) =>
      step(SignInCall.accessKey, {'key': key});

  /// Signs in by the name of an account alone.
  Future<SignInReply> account(String account) =>
      step(SignInCall.account, {'name': account});

  /// Continues as who a proxy in front says.
  Future<SignInReply> proxy() => step(SignInCall.proxy);

  /// Asks for a challenge for a passkey to sign, of [account] when one is
  /// named. A host that refuses answers a [SignInReply] instead.
  Future<SignInPasskeyReply> passkeyChallenge([String? account]) async {
    final sent = _token;
    final turn = _turn;
    final data = await _send(
      _request(SignInCall.passkeyChallenge, {'name': ?account}),
    );
    // A challenge has no `kind`; every answer has one.
    if (data is Map && data.containsKey('kind')) {
      return _read(data, sent, turn);
    }
    return SignInChallenge.fromData(data);
  }

  /// Sends the passkey's signed answer, [response] being the browser's as JSON
  /// text and [handle] the challenge's.
  Future<SignInReply> passkey(String response, {String? handle}) =>
      step(SignInCall.passkey, {'response': response, 'handle': ?handle});

  /// Makes a call of the application's own, or any other, and reads its answer
  /// as a step's. `token` is the client's key: a [body] that has it throws
  /// [ArgumentError].
  Future<SignInReply> step(
    String call, [
    Map<String, Object?> body = const {},
  ]) async {
    final sent = _token;
    final turn = _turn;
    final data = await _send(_request(call, body));
    return _read(data, sent, turn);
  }

  /// Gives up the sign-in that waits. The token is dropped at once, so an answer
  /// still on its way does not bring it back; it stays dropped when the request
  /// that tells the host throws. The host's answer is not read.
  Future<void> startAgain() async {
    final request = _request(SignInCall.startAgain, const {});
    _drop();
    await _send(request);
  }

  SignInRequest _request(String call, Map<String, Object?> body) {
    if (body.containsKey('token')) {
      throw ArgumentError('`token` is the client\'s own key');
    }
    return SignInRequest(call, {...body, 'token': ?_token});
  }

  void _drop() {
    _token = null;
    _turn++;
  }

  // Reads the answer to a request sent with the token [sent] at [turn].
  SignInReply _read(Object? data, String? sent, int turn) {
    final reply = SignInReply.fromData(data);
    if (turn != _turn) return reply;
    switch (reply) {
      case SignInReplyDone():
        _drop();
      // An end is that of the sign-in the request named, not of a later one.
      case SignInReplyRefused(:final ended):
        if (ended && _token == sent) _drop();
      case SignInReplyMore(:final next):
        final token = (data! as Map)['token'] as String?;
        if (token != null) {
          _token = token;
        } else if (!next && _token == sent) {
          // A first offer: nothing waits.
          _token = null;
        }
    }
    return reply;
  }
}
