/// The cases `crates/coqui-access-signin/tests/sign_in_cases.rs` writes from the
/// Rust types: what this package reads is what the Rust side writes.
library;

import 'package:coqui_access/sign_in.dart';
import 'package:test/test.dart';

import 'support/cases.dart';

typedef Case = Map<String, Object?>;

void main() {
  late Map<String, Object?> cases;
  setUpAll(() async => cases = await readCases('test/sign_in_cases.json'));

  List<Case> of(String group) => (cases[group] as List).cast<Case>();

  Case reply(String name, [String group = 'answers']) =>
      of(group).singleWhere((c) => c['name'] == name)['reply'] as Case;

  SignInReply read(String name) => SignInReply.fromData(reply(name));

  test('every answer is read as its kind, with what it carries', () {
    final seen = <Type>{};
    for (final c in of('answers')) {
      final sent = c['reply'] as Case;
      final name = c['name'] as String;
      final answer = SignInReply.fromData(sent);
      seen.add(answer.runtimeType);
      switch (answer) {
        case SignInReplyDone():
          expect(sent['kind'], 'done', reason: name);
          expect(answer.reply, same(sent), reason: name);
          expect(answer.data, sent['data'], reason: name);
        case SignInReplyMore():
          expect(sent['kind'], 'more', reason: name);
          expect(answer.methods, sent['methods'], reason: name);
          expect(answer.next, sent['next'], reason: name);
          expect(answer.endsInS, sent['ends_in_s'], reason: name);
          expect(answer.setup, sent['setup'], reason: name);
          expect(answer.certificate, sent['certificate'], reason: name);
        case SignInReplyRefused():
          expect(sent['kind'], 'refused', reason: name);
          expect(answer.reason, sent['reason'], reason: name);
          expect(answer.ended, sent['ended'], reason: name);
          expect(answer.againInS, sent['again_in_s'], reason: name);
      }
    }
    expect(seen, {SignInReplyDone, SignInReplyMore, SignInReplyRefused});
  });

  test('the answers say what their names say', () {
    final first = read('the first question: what to show') as SignInReplyMore;
    expect(first.methods, ['password', 'certificate']);
    expect(
      (first.next, first.endsInS, first.certificate),
      (false, null, false),
    );

    expect((read('signed in already') as SignInReplyDone).data, isNull);
    final own =
        (read('signed in, with the host\'s own data') as SignInReplyDone).data
            as Map;
    expect(own['session'], 'host-session');
    expect(own['kind'], 'not_the_answer\'s');
    expect((own['ticket'] as Map)['for'], ['a', 'b']);
    expect(
      (read('signed in, with data that is no map') as SignInReplyDone).data,
      ['one', 2],
    );

    final waiting = read('a password passed: a code is asked');
    expect((waiting as SignInReplyMore).endsInS, 300);
    expect(waiting.methods, ['totp', 'recovery_code']);
    expect((read('no seconds left') as SignInReplyMore).endsInS, 0);
    expect((read('a code to set up now') as SignInReplyMore).setup, 'allowed');
    expect(
      (read('a code somebody else must set up') as SignInReplyMore).setup,
      'administrator',
    );
    expect((read('a method id nobody knows') as SignInReplyMore).methods, [
      'password',
      'retina_scan',
    ]);
    expect((read('nothing to offer') as SignInReplyMore).methods, isEmpty);

    final words = <String>{};
    for (final c in of('answers')) {
      final answer = SignInReply.fromData(c['reply']);
      if (answer is SignInReplyRefused) words.add(answer.reason);
    }
    expect(words, {
      'failed',
      'ended',
      'not_offered',
      'too_many_attempts',
      'unavailable',
      'no_certificate',
      'certificate_expired',
      'certificate_not_enrolled',
      'disabled',
      'banned_by_the_host',
    });
    expect((read('refused: ended') as SignInReplyRefused).ended, isTrue);
    final busy = read('refused: a busy server says when') as SignInReplyRefused;
    expect((busy.againInS, busy.ended), (30, false));
    final spent =
        read('refused: the last try spent, and a wait') as SignInReplyRefused;
    expect((spent.againInS, spent.ended), (60, true));
    expect(
      (read('refused: no seconds to wait') as SignInReplyRefused).againInS,
      0,
    );
  });

  test('a challenge is read whole, with and without a handle', () async {
    final handled = reply('a challenge with a handle', 'challenges');
    final bare = reply('a challenge with no handle', 'challenges');
    for (final sent in [handled, bare]) {
      final got = await SignInClient(
        send: (_) async => sent,
      ).passkeyChallenge();
      final challenge = got as SignInChallenge;
      expect(challenge.options, sent['options']);
      expect(challenge.options, contains('"somethingNew":true'));
      expect(challenge.handle, sent['handle']);
    }
    expect(handled['handle'], 'kept-by-the-host');
    expect(bare.containsKey('handle'), isFalse);
  });

  test('the token of a waiting step is sent with the next', () async {
    final sent = <SignInRequest>[];
    final client = SignInClient(
      send: (request) async {
        sent.add(request);
        return reply('a password passed: a code is asked');
      },
    );
    await client.password('ana', 'pw');
    await client.code('000000');
    expect(
      sent.last.body['token'],
      reply('a password passed: a code is asked')['token'],
    );
    expect(sent.last.body['token'], isNotNull);
  });
}
