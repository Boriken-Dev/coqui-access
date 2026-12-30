/// The sign-in client against a host built from the Rust crates, over HTTP on
/// 127.0.0.1: a password, then a one-time code.
library;

import 'dart:async';
import 'dart:convert';

import 'package:coqui_access/sign_in.dart';
import 'package:http/http.dart' as http;
import 'package:stream_channel/stream_channel.dart';
import 'package:test/test.dart';

/// The example server, and an application's sender for it.
final class Host {
  Host._(this._channel, this._events, this.url, this.name, this.password);

  static Future<Host> start([List<String> options = const []]) async {
    final channel = spawnHybridUri(
      'support/sign_in_server.dart',
      message: options,
    );
    final events = StreamIterator(channel.stream);
    await events.moveNext();
    final hello = events.current as Map;
    if (hello['error'] case final String error) fail(error);
    final host = Host._(
      channel,
      events,
      Uri.parse(hello['url'] as String),
      hello['name'] as String,
      hello['password'] as String,
    );
    addTearDown(host.stop);
    return host;
  }

  final StreamChannel<Object?> _channel;
  final StreamIterator<Object?> _events;
  final Uri url;
  final String name;
  final String password;

  /// The session the host gave, sent as a header from then on.
  String? session;
  var _stopped = false;

  Future<void> stop() async {
    if (_stopped) return;
    _stopped = true;
    _channel.sink.add('stop');
    await _events.moveNext();
    await _events.cancel();
  }

  Future<http.Response> post(String path, Object? body) => http
      .post(
        url.resolve(path),
        headers: {
          'content-type': 'application/json',
          if (session != null) 'authorization': 'Bearer $session',
        },
        body: jsonEncode(body),
      )
      .timeout(const Duration(seconds: 10));

  /// What an application gives the package: a refusal comes with a status of
  /// its own and is a reply all the same.
  Future<Object?> send(SignInRequest request) async {
    final reply = await post('/sign-in/${request.call}', request.body);
    final body = jsonDecode(reply.body);
    if (reply.statusCode == 200 || body is Map && body['kind'] == 'refused') {
      return body;
    }
    throw Exception('${request.call} answered ${reply.statusCode}');
  }

  /// The code the person's authenticator app shows now.
  Future<String> code() async =>
      (jsonDecode((await post('/authenticator', {})).body) as Map)['code']
          as String;

  Future<Object?> whoami() async =>
      jsonDecode((await post('/whoami', {})).body);
}

/// A code that is not [code].
String wrong(String code) => code == '000000' ? '000001' : '000000';

void main() {
  test('signs in with a password and then a code', () async {
    final host = await Host.start();
    final client = SignInClient(send: host.send);

    final first = await client.offer() as SignInReplyMore;
    expect(first.methods, ['password']);
    expect((first.next, first.endsInS), (false, null));

    final bad = await client.password(host.name, 'nope') as SignInReplyRefused;
    expect((bad.reason, bad.ended, bad.againInS), ('failed', false, null));

    final second =
        await client.password(host.name, host.password) as SignInReplyMore;
    expect(second.methods, ['totp']);
    expect(second.next, isTrue);
    expect(second.endsInS, inInclusiveRange(290, 300));

    // Asked again, the host takes the waiting step back by its token.
    final again = await client.offer() as SignInReplyMore;
    expect((again.next, again.methods.single), (true, 'totp'));

    final code = await host.code();
    final refused = await client.code(wrong(code)) as SignInReplyRefused;
    expect((refused.reason, refused.ended), ('failed', false));

    final done = await client.code(code) as SignInReplyDone;
    host.session = (done.data! as Map)['session'] as String;
    expect(await host.whoami(), {'person': isNotEmpty});
    expect(await client.offer(), isA<SignInReplyDone>());
  });

  test('a last try spent ends the sign-in and says to wait', () async {
    final host = await Host.start(['--tries', '1']);
    final client = SignInClient(send: host.send);
    await client.password(host.name, host.password);

    final spent =
        await client.code(wrong(await host.code())) as SignInReplyRefused;
    expect(
      (spent.reason, spent.ended, spent.againInS),
      ('too_many_attempts', true, 30),
    );
    // Nothing waits, and nothing of it is sent.
    expect((await client.offer() as SignInReplyMore).next, isFalse);
  });

  test('starting again ends the waiting sign-in at the host', () async {
    final host = await Host.start();
    String? token;
    final client = SignInClient(
      send: (request) async {
        token = request.body['token'] as String? ?? token;
        return host.send(request);
      },
    );
    await client.password(host.name, host.password);
    await client.offer();
    expect(token, isNotNull);
    await client.startAgain();
    final kept = await host.send(
      SignInRequest(SignInCall.code, {
        'code': await host.code(),
        'token': token,
      }),
    );
    expect(kept, containsPair('reason', 'ended'));
  });

  test('starting again ends the session the request brings', () async {
    final host = await Host.start();
    final client = SignInClient(send: host.send);
    await client.password(host.name, host.password);
    final done = await client.code(await host.code()) as SignInReplyDone;
    host.session = (done.data! as Map)['session'] as String;
    expect(await host.whoami(), {'person': isNotEmpty});

    await client.startAgain();

    final whoami = await host.post('/whoami', {});
    expect(whoami.statusCode, 401);
    expect(jsonDecode(whoami.body), 'not signed in');
    final first = await client.offer() as SignInReplyMore;
    expect(first.methods, ['password']);
    expect((first.next, first.endsInS), (false, null));
  });

  test('a host that is not there throws and is no refusal', () async {
    final host = await Host.start();
    final client = SignInClient(send: host.send);
    await host.stop();
    await expectLater(client.offer(), throwsA(isNot(isA<SignInReplyError>())));
  });
}
