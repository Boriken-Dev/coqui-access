/// The client's own rules: what it sends, when it keeps and drops the token,
/// what it refuses to read and what it never shows.
library;

import 'dart:async';

import 'package:coqui_access/sign_in.dart';
import 'package:test/test.dart';

/// A host that answers what it is told to, and keeps what was sent.
final class Host {
  final sent = <SignInRequest>[];
  Object? answer = const {'kind': 'done'};
  Object? error;

  /// Answers waited for, when [held].
  final waiting = <Completer<Object?>>[];
  var held = false;

  Future<Object?> send(SignInRequest request) {
    sent.add(request);
    if (held) {
      final completer = Completer<Object?>();
      waiting.add(completer);
      return completer.future;
    }
    if (error case final Object thrown) return Future.error(thrown);
    return Future.value(answer);
  }

  /// The token the last request carried.
  Object? get token => sent.last.body['token'];
}

Map<String, Object?> more(String? token, {bool next = true}) => {
  'kind': 'more',
  'methods': ['totp'],
  'next': next,
  'token': ?token,
};

Map<String, Object?> refused(
  String reason, {
  bool ended = false,
  Object? againInS,
}) => {
  'kind': 'refused',
  'reason': reason,
  'ended': ended,
  'again_in_s': ?againInS,
};

/// A client with the token `t1` of a waiting sign-in.
Future<(Host, SignInClient)> waitingOn([String token = 't1']) async {
  final host = Host()..answer = more(token);
  final client = SignInClient(send: host.send);
  await client.password('ana', 'pw');
  return (host, client);
}

/// The token the next request carries.
Future<Object?> heldToken(Host host, SignInClient client) async {
  host
    ..error = StateError('looking')
    ..held = false;
  await expectLater(client.step('look'), throwsStateError);
  host.error = null;
  return host.token;
}

void main() {
  test('each call sends its name and body', () async {
    final host = Host()..answer = refused('failed');
    final client = SignInClient(send: host.send);
    final calls = <Future<Object?> Function()>[
      client.offer,
      () => client.password('ana', 'pw'),
      () => client.password(null, 'pw'),
      () => client.code('123456'),
      () => client.recoveryCode('AAAAA-BBBBB'),
      client.certificate,
      () => client.accessKey('k'),
      () => client.account('ana'),
      client.proxy,
      client.passkeyChallenge,
      () => client.passkeyChallenge('ana'),
      () => client.passkey('{"id":1}'),
      () => client.passkey('{"id":1}', handle: 'h'),
      client.startAgain,
      () => client.step('handoff', {'to': 'portal'}),
    ];
    for (final call in calls) {
      await call();
    }
    expect(host.sent.map((r) => [r.call, r.body]).toList(), [
      ['offer', <String, Object?>{}],
      [
        'password',
        {'name': 'ana', 'password': 'pw'},
      ],
      [
        'password',
        {'password': 'pw'},
      ],
      [
        'code',
        {'code': '123456'},
      ],
      [
        'recovery_code',
        {'code': 'AAAAA-BBBBB'},
      ],
      ['certificate', <String, Object?>{}],
      [
        'access_key',
        {'key': 'k'},
      ],
      [
        'account',
        {'name': 'ana'},
      ],
      ['proxy', <String, Object?>{}],
      ['passkey_challenge', <String, Object?>{}],
      [
        'passkey_challenge',
        {'name': 'ana'},
      ],
      [
        'passkey',
        {'response': '{"id":1}'},
      ],
      [
        'passkey',
        {'response': '{"id":1}', 'handle': 'h'},
      ],
      ['start_again', <String, Object?>{}],
      [
        'handoff',
        {'to': 'portal'},
      ],
    ]);
  });

  group('the token', () {
    test('is sent with every request while the sign-in waits', () async {
      final (host, client) = await waitingOn();
      host.answer = refused('failed');
      for (final call in <Future<Object?> Function()>[
        client.offer,
        () => client.code('1'),
        client.passkeyChallenge,
        () => client.step('handoff'),
        client.startAgain,
      ]) {
        await call();
        expect(host.token, 't1', reason: host.sent.last.call);
      }
    });

    test('stays with a host that does not repeat it', () async {
      final (host, client) = await waitingOn();
      host.answer = more(null);
      await client.code('1');
      expect(await heldToken(host, client), 't1');
    });

    test('is the last one given', () async {
      final (host, client) = await waitingOn();
      host.answer = more('t2');
      await client.code('1');
      expect(await heldToken(host, client), 't2');
    });

    test('is dropped when the sign-in is done', () async {
      final (host, client) = await waitingOn();
      host.answer = const {'kind': 'done'};
      await client.code('1');
      expect(await heldToken(host, client), isNull);
    });

    test('is dropped when a refusal says the sign-in ended', () async {
      final (host, client) = await waitingOn();
      host.answer = refused('too_many_attempts', ended: true);
      await client.code('1');
      expect(await heldToken(host, client), isNull);
    });

    test('is kept through any other refusal', () async {
      final (host, client) = await waitingOn();
      // The word alone ends nothing: the reply's `ended` says it.
      for (final reason in ['failed', 'ended', 'unavailable']) {
        host.answer = refused(reason);
        await client.code('1');
        expect(await heldToken(host, client), 't1', reason: reason);
      }
    });

    test('is dropped by a first offer: nothing waits any more', () async {
      final (host, client) = await waitingOn();
      host.answer = more(null, next: false);
      await client.offer();
      expect(await heldToken(host, client), isNull);
    });

    test('is dropped when started again', () async {
      final (host, client) = await waitingOn();
      host.answer = null;
      await client.startAgain();
      expect(host.token, 't1', reason: 'the host is told which');
      expect(await heldToken(host, client), isNull);
    });

    test('is dropped when started again and the host is not there', () async {
      final (host, client) = await waitingOn();
      host.error = StateError('offline');
      await expectLater(client.startAgain(), throwsStateError);
      expect(await heldToken(host, client), isNull);
    });

    test('is kept when a request gets no answer', () async {
      final (host, client) = await waitingOn();
      final thrown = Exception('timed out');
      host.error = thrown;
      for (final call in <Future<Object?> Function()>[
        client.offer,
        () => client.code('1'),
        client.passkeyChallenge,
      ]) {
        await expectLater(call(), throwsA(same(thrown)));
      }
      expect(await heldToken(host, client), 't1');
    });

    test('is kept when the answer cannot be read', () async {
      final (host, client) = await waitingOn();
      host.answer = {'kind': 'held', 'token': 't9'};
      await expectLater(client.code('1'), throwsA(isA<SignInReplyError>()));
      expect(await heldToken(host, client), 't1');
    });

    test('of a challenge that is refused as ended is dropped', () async {
      final (host, client) = await waitingOn();
      host.answer = refused('ended', ended: true);
      expect(await client.passkeyChallenge(), isA<SignInReplyRefused>());
      expect(await heldToken(host, client), isNull);
    });
  });

  group('an answer that comes late', () {
    test('after start again brings no token back', () async {
      final (host, client) = await waitingOn();
      host.held = true;
      final code = client.code('1');
      final again = client.startAgain();
      host.waiting[1].complete(null);
      await again;
      host.waiting[0].complete(more('old'));
      expect(await code, isA<SignInReplyMore>());
      expect(await heldToken(host, client), isNull);
    });

    test('of a first step after start again stores none', () async {
      final host = Host()..held = true;
      final client = SignInClient(send: host.send);
      final password = client.password('ana', 'pw');
      final again = client.startAgain();
      host.waiting[1].complete(null);
      host.waiting[0].complete(more('old'));
      await Future.wait([password, again]);
      expect(await heldToken(host, client), isNull);
    });

    test('for a challenge after start again brings none back', () async {
      final (host, client) = await waitingOn();
      host.held = true;
      final asked = client.passkeyChallenge();
      final again = client.startAgain();
      host.waiting[1].complete(null);
      host.waiting[0].complete(more('old'));
      await Future.wait<Object?>([asked, again]);
      expect(await heldToken(host, client), isNull);
    });

    test('after the sign-in was done brings none back', () async {
      final (host, client) = await waitingOn();
      host.held = true;
      final first = client.code('1');
      final second = client.code('2');
      host.waiting[0].complete(const {'kind': 'done'});
      await first;
      host.waiting[1].complete(more('t1'));
      await second;
      expect(await heldToken(host, client), isNull);
    });

    test('that ends an older sign-in leaves the newer token', () async {
      final (host, client) = await waitingOn();
      host.held = true;
      final old = client.code('1');
      final newer = client.password('ana', 'pw');
      host.waiting[1].complete(more('t2'));
      await newer;
      host.waiting[0].complete(refused('ended', ended: true));
      await old;
      expect(await heldToken(host, client), 't2');
    });

    test('that offered a beginning leaves a token given since', () async {
      final host = Host()..held = true;
      final client = SignInClient(send: host.send);
      final offer = client.offer();
      final password = client.password('ana', 'pw');
      host.waiting[1].complete(more('t1'));
      await password;
      host.waiting[0].complete(more(null, next: false));
      await offer;
      expect(await heldToken(host, client), 't1');
    });
  });

  test('an answer that cannot be read is never a sign-in', () async {
    for (final answer in <Object?>[
      null,
      'done',
      <Object?>[],
      <String, Object?>{},
      {'kind': 'Done'},
      {'kind': 1},
      {'kind': 'held'},
      {'kind': 'more'},
      {'kind': 'more', 'methods': 'password'},
      {
        'kind': 'more',
        'methods': [1],
      },
      {'kind': 'more', 'methods': <Object?>[], 'next': 'yes'},
      {'kind': 'more', 'methods': <Object?>[], 'ends_in_s': -1},
      {'kind': 'more', 'methods': <Object?>[], 'ends_in_s': 1.5},
      {'kind': 'more', 'methods': <Object?>[], 'ends_in_s': '1'},
      {'kind': 'more', 'methods': <Object?>[], 'token': ''},
      {'kind': 'more', 'methods': <Object?>[], 'token': 1},
      {'kind': 'more', 'methods': <Object?>[], 'setup': true},
      {'kind': 'more', 'methods': <Object?>[], 'certificate': 'no'},
      {'kind': 'refused'},
      {'kind': 'refused', 'reason': 2},
      {'kind': 'refused', 'reason': 'failed', 'ended': 0},
      {'kind': 'refused', 'reason': 'failed', 'again_in_s': -1},
      // A challenge's shape answers no step.
      {'options': '{}'},
    ]) {
      final client = SignInClient(send: (_) async => answer);
      await expectLater(
        client.password('ana', 'pw'),
        throwsA(isA<SignInReplyError>()),
        reason: '$answer',
      );
    }
    for (final answer in <Object?>[
      null,
      <String, Object?>{},
      {'options': ''},
      {'options': 1},
      {'options': '{}', 'handle': 2},
      {'kind': 'challenge', 'options': '{}'},
    ]) {
      final client = SignInClient(send: (_) async => answer);
      await expectLater(
        client.passkeyChallenge(),
        throwsA(isA<SignInReplyError>()),
        reason: '$answer',
      );
    }
  });

  test('a browser\'s whole numbers are doubles', () async {
    final waits =
        SignInReply.fromData({
              'kind': 'more',
              'methods': <Object?>[],
              'next': true,
              'ends_in_s': 30.0,
            })
            as SignInReplyMore;
    expect(waits.endsInS, 30);
    final held =
        SignInReply.fromData(refused('unavailable', againInS: 5.0))
            as SignInReplyRefused;
    expect(held.againInS, 5);
  });

  test('a key a host adds and a word nobody knows are no failure', () {
    final answer =
        SignInReply.fromData({
              'kind': 'refused',
              'reason': 'Une raison à soi',
              'extra': {'a': 1},
            })
            as SignInReplyRefused;
    expect((answer.reason, answer.ended), ('Une raison à soi', false));
    final waits =
        SignInReply.fromData({
              'kind': 'more',
              'methods': ['retina_scan'],
              'setup': 'soon',
              'extra': 1,
            })
            as SignInReplyMore;
    expect((waits.methods.single, waits.setup), ('retina_scan', 'soon'));
  });

  test('the token is the client\'s own key', () async {
    final host = Host();
    final client = SignInClient(send: host.send);
    await expectLater(
      client.step('handoff', {'token': 's3cret'}),
      throwsA(
        isA<ArgumentError>().having(
          (e) => '$e',
          'toString',
          isNot(contains('s3cret')),
        ),
      ),
    );
    expect(host.sent, isEmpty);
  });

  test('no toString or error holds a secret', () async {
    const secret = 's3cret';
    final host = Host()..answer = more(secret);
    final client = SignInClient(send: host.send);
    final shown = <Object?>[
      await client.password(secret, secret),
      await client.code(secret),
      await client.accessKey(secret),
      client,
      ...host.sent,
    ];
    host.answer = {
      'kind': 'done',
      'data': {'ticket': secret},
    };
    shown.add(await client.recoveryCode(secret));
    host.answer = {'options': secret, 'handle': secret};
    shown.add(await client.passkeyChallenge());
    for (final answer in <Object?>[
      {'kind': secret},
      {'kind': 'more', 'methods': secret},
      {
        'kind': 'more',
        'methods': <Object?>[],
        'token': [secret],
      },
      {'kind': 'refused', 'reason': 'x', 'ended': secret},
      {'kind': 'refused', 'reason': 'x', 'again_in_s': secret},
    ]) {
      host.answer = answer;
      try {
        await client.password('ana', secret);
        fail('read: $answer');
      } on SignInReplyError catch (error) {
        shown.add(error);
      }
    }
    for (final one in shown) {
      expect('$one', isNot(contains(secret)), reason: '${one.runtimeType}');
    }
  });
}
