import 'dart:async';

import 'package:coqui_access/pairing.dart';
import 'package:test/test.dart';

import 'support/fake.dart';

void main() {
  late FakeClock clock;
  late FakeHost host;
  late Pairing pairing;

  setUp(() {
    clock = FakeClock();
    host = FakeHost(clock)..answer();
    pairing = Pairing(send: host.send, clock: clock);
  });

  Future<Watched> television() async {
    final watched = Watched(pairing.ask('Living room'));
    await clock.advance(Duration.zero);
    return watched;
  }

  Future<Watched> telephone() async {
    final watched = Watched(pairing.take(offer, "Ana's telephone"));
    await clock.advance(Duration.zero);
    return watched;
  }

  group('a television', () {
    test('sends nothing until it is listened to', () async {
      pairing.ask('Living room');
      await clock.seconds(10);
      expect(host.requests, isEmpty);
    });

    test('asks with its name and shows the code until a time', () async {
      final tv = await television();
      expect(host.requests.single.call, PairingCall.ask);
      expect(host.requests.single.body, {'name': 'Living room'});
      final shown = tv.last as PairingCodeShown;
      expect(shown.code, 'ABC123');
      expect(shown.until, clock.start.add(const Duration(seconds: 300)));
    });

    test('polls every again_s, with the token', () async {
      var again = 3;
      host.answer(poll: () => waiting(again));
      final tv = await television();
      await clock.seconds(2.9);
      expect(host.count(PairingCall.poll), 0);
      await clock.seconds(3.1);
      expect(host.at(PairingCall.poll), [3, 6]);
      expect(host.requests.last.body, {'token': token});
      again = 7;
      await clock.seconds(20);
      expect(host.at(PairingCall.poll), [3, 6, 9, 16, 23]);
      expect(tv.states, hasLength(1), reason: 'waiting is not news');
    });

    test('says it is full and when it asks again, and does', () async {
      var answers = [full(42), asked()];
      host.answer(ask: () => answers.removeAt(0));
      final tv = await television();
      expect((tv.last as PairingFull).againIn, const Duration(seconds: 42));
      await clock.seconds(41);
      expect(host.requests, hasLength(1));
      await clock.seconds(1);
      expect(host.at(PairingCall.ask), [0, 42]);
      expect(tv.last, isA<PairingCodeShown>());
    });

    test('is signed in with the reply the host sent, untouched', () async {
      final reply = approved();
      host.answer(poll: () => reply);
      final tv = await television();
      await clock.seconds(3);
      expect((tv.last as PairingSignedIn).reply, same(reply));
      expect(tv.done, isTrue);
      await clock.seconds(600);
      expect(host.requests, hasLength(2), reason: 'nothing after the end');
      expect(clock.pending, 0);
    });

    test('stops at denied and does not ask again', () async {
      host.answer(poll: denied);
      final tv = await television();
      await clock.seconds(600);
      expect(tv.last, isA<PairingDenied>());
      expect(tv.done, isTrue);
      expect(host.count(PairingCall.ask), 1);
      expect(host.count(PairingCall.cancel), 0);
      expect(clock.pending, 0);
    });

    test('asks again after gone and shows the new code', () async {
      final codes = ['ABC123', 'XYZ789'];
      final polls = [gone(), waiting()];
      host.answer(
        ask: () => asked(code: codes.removeAt(0)),
        poll: () => polls.removeAt(0),
      );
      final tv = await television();
      await clock.seconds(3);
      expect(host.at(PairingCall.ask), [0, 3]);
      expect(tv.states.map((s) => (s as PairingCodeShown).code), [
        'ABC123',
        'XYZ789',
      ]);
      expect(tv.done, isFalse);
    });
  });

  group('a request that fails', () {
    test('is told and asked again, waiting longer up to a minute', () async {
      host.respond = (_) => throw Exception('no network');
      final tv = await television();
      await clock.seconds(183);
      expect(host.at(PairingCall.ask), [0, 1, 3, 7, 15, 31, 63, 123, 183]);
      final failed = tv.states.cast<PairingFailed>().toList();
      expect(failed.map((s) => s.retryIn.inSeconds), [
        1, 2, 4, 8, 16, 32, 60, 60, 60, //
      ]);
      expect(failed.last.error, isA<Exception>());
      expect(failed.last.shown, isNull);
    });

    test('keeps the code on the screen, and shows it again after', () async {
      var down = true;
      host.answer(poll: () => down ? throw Exception('no network') : waiting());
      final tv = await television();
      final shown = tv.last;
      await clock.seconds(3 + 3 + 6);
      expect(host.at(PairingCall.poll), [3, 6, 12]);
      final failed = tv.states.skip(1).cast<PairingFailed>().toList();
      expect(failed.map((s) => s.retryIn.inSeconds), [3, 6, 12]);
      expect(failed.map((s) => s.shown), everyElement(same(shown)));
      down = false;
      await clock.seconds(12);
      expect(tv.last, same(shown));
      // Once: the next waiting is not news.
      await clock.seconds(3);
      expect(tv.states, hasLength(5));
    });

    test('starts from the shortest wait after a success', () async {
      var down = true;
      host.answer(poll: () => down ? throw Exception('no network') : waiting());
      final tv = await television();
      await clock.seconds(6);
      down = false;
      await clock.seconds(6);
      down = true;
      await clock.seconds(3);
      expect((tv.last as PairingFailed).retryIn, const Duration(seconds: 3));
    });

    test('shows the code only while the code lasts', () async {
      host.answer(
        ask: () => asked(leftS: 20),
        poll: () => throw Exception('no network'),
      );
      final tv = await television();
      await clock.seconds(19.9);
      expect((tv.last as PairingFailed).shown, isA<PairingCodeShown>());
      final told = tv.states.length;
      await clock.seconds(0.1);
      expect(tv.states, hasLength(told + 1), reason: 'told when it ends');
      final over = tv.last as PairingFailed;
      expect(over.shown, isNull);
      expect(over.retryIn, const Duration(seconds: 4), reason: 'at 24 s');
      await clock.seconds(10);
      expect((tv.last as PairingFailed).shown, isNull);
    });

    test('asks again when the host comes back and it is gone', () async {
      var down = true;
      final codes = ['ABC123', 'XYZ789'];
      final polls = [gone(), waiting()];
      host.answer(
        ask: () => asked(code: codes.removeAt(0)),
        poll: () => down ? throw Exception('no network') : polls.removeAt(0),
      );
      final tv = await television();
      await clock.seconds(10);
      down = false;
      await clock.seconds(2);
      expect(host.at(PairingCall.ask), [0, 12]);
      expect((tv.last as PairingCodeShown).code, 'XYZ789');
    });

    test('includes a reply that cannot be read', () async {
      final answers = <Object?>[
        'not a map',
        {'kind': 'something else'},
        {...asked(), 'code': null},
        asked(),
      ];
      host.answer(ask: () => answers.removeAt(0));
      final tv = await television();
      await clock.seconds(7);
      expect(tv.states.take(3).map((s) => (s as PairingFailed).error), [
        isA<PairingReplyError>(),
        isA<PairingReplyError>(),
        isA<PairingReplyError>(),
      ]);
      expect(tv.last, isA<PairingCodeShown>());
    });

    test('is one a sender throws at once', () async {
      pairing = Pairing(
        send: (_) => throw StateError('thrown, not answered'),
        clock: clock,
      );
      final tv = await television();
      expect((tv.last as PairingFailed).error, isStateError);
    });
  });

  group('cancelling', () {
    test('stops everything and tells the host once', () async {
      final tv = await television();
      await clock.seconds(3);
      await tv.subscription.cancel();
      await clock.seconds(600);
      expect(host.count(PairingCall.cancel), 1);
      expect(host.requests.last.body, {'token': token});
      expect(host.requests, hasLength(3), reason: 'ask, poll, cancel');
      expect(clock.pending, 0);
    });

    test('while asking gives the request up when it arrives', () async {
      final reply = Completer<Object?>();
      host.respond = (request) =>
          request.call == PairingCall.ask ? reply.future : true;
      final tv = await television();
      await tv.subscription.cancel();
      expect(host.count(PairingCall.cancel), 0);
      reply.complete(asked());
      await clock.seconds(600);
      expect(host.requests.map((r) => r.call), [
        PairingCall.ask,
        PairingCall.cancel,
      ]);
      expect(tv.states, isEmpty);
    });

    test('while a poll is on its way says nothing more', () async {
      final reply = Completer<Object?>();
      host.answer(poll: () => reply.future);
      final tv = await television();
      await clock.seconds(3);
      await tv.subscription.cancel();
      reply.complete(approved());
      await clock.seconds(600);
      expect(tv.states, hasLength(1));
      expect(host.count(PairingCall.cancel), 1);
    });

    test('while requests fail stops asking', () async {
      host.respond = (_) => throw Exception('no network');
      final tv = await television();
      await tv.subscription.cancel();
      await clock.seconds(600);
      expect(host.requests, hasLength(1));
      expect(clock.pending, 0);
    });

    test('while full stops asking, with nothing to give up', () async {
      host.answer(ask: () => full());
      final tv = await television();
      await tv.subscription.cancel();
      await clock.seconds(600);
      expect(host.requests, hasLength(1));
      expect(clock.pending, 0);
    });

    test('after the end tells the host nothing', () async {
      host.answer(poll: approved);
      final done = pairing
          .ask('Living room')
          .firstWhere((s) => s is PairingSignedIn);
      await clock.seconds(3);
      await done;
      expect(host.count(PairingCall.cancel), 0);
    });

    test('does not wait for the host, and ignores its failure', () async {
      final never = Completer<Object?>();
      var fail = false;
      host.respond = (request) {
        if (request.call != PairingCall.cancel) return asked();
        return fail ? throw Exception('no network') : never.future;
      };
      final first = await television();
      await first.subscription.cancel().timeout(const Duration(seconds: 5));
      fail = true;
      final second = await television();
      await second.subscription.cancel();
      await clock.seconds(1);
      expect(host.count(PairingCall.cancel), 2);
    });
  });

  group('a telephone', () {
    test('takes the offer and shows the code to compare', () async {
      final phone = await telephone();
      expect(host.requests.single.call, PairingCall.take);
      expect(host.requests.single.body, {
        'offer': offer,
        'name': "Ana's telephone",
      });
      final shown = phone.last as PairingCompareShown;
      expect(shown.compare, 'M4T7');
      expect(shown.until, clock.start.add(const Duration(seconds: 300)));
    });

    test('then polls without asking again, until signed in', () async {
      final reply = approved();
      final polls = [waiting(), reply];
      host.answer(poll: () => polls.removeAt(0));
      final phone = await telephone();
      await clock.seconds(6);
      expect((phone.last as PairingSignedIn).reply, same(reply));
      expect(phone.done, isTrue);
      expect(host.requests.map((r) => r.call), [
        PairingCall.take,
        PairingCall.poll,
        PairingCall.poll,
      ]);
    });

    test('says when there was nothing to take', () async {
      host.answer(take: () => null);
      final phone = await telephone();
      await clock.seconds(600);
      expect(phone.states, [isA<PairingOfferNotTaken>()]);
      expect(phone.done, isTrue);
      expect(host.requests, hasLength(1));
    });

    test('ends at gone and never asks', () async {
      host.answer(poll: gone);
      final phone = await telephone();
      await clock.seconds(600);
      expect(phone.last, isA<PairingEnded>());
      expect(phone.done, isTrue);
      expect(host.count(PairingCall.ask), 0);
      expect(host.count(PairingCall.take), 1);
    });

    test('tries a failed take again, and stops at denied', () async {
      var down = true;
      host.answer(
        take: () => down ? throw Exception('no network') : taken(),
        poll: denied,
      );
      final phone = await telephone();
      down = false;
      await clock.seconds(4);
      expect(phone.states, [
        isA<PairingFailed>(),
        isA<PairingCompareShown>(),
        isA<PairingDenied>(),
      ]);
      expect(host.at(PairingCall.take), [0, 1]);
    });

    test('gives its request up when cancelled', () async {
      final phone = await telephone();
      await phone.subscription.cancel();
      await clock.seconds(600);
      expect(host.requests.map((r) => r.call), [
        PairingCall.take,
        PairingCall.cancel,
      ]);
    });
  });

  group("the device's clock", () {
    test('never ends a code by the time the host named', () async {
      // `ends` is decades past by one clock and decades ahead by this one.
      host.answer(
        ask: () => {...asked(leftS: 30), 'ends': 0},
        poll: () => throw Exception('no network'),
      );
      final tv = await television();
      final shown = tv.states.first as PairingCodeShown;
      expect(shown.until, clock.start.add(const Duration(seconds: 30)));
      await clock.seconds(10);
      expect((tv.last as PairingFailed).shown, same(shown));
    });

    test('shows no time when the host sent none', () async {
      host.answer(
        ask: () => asked(leftS: null),
        poll: () => throw Exception('no network'),
      );
      final tv = await television();
      expect((tv.last as PairingCodeShown).until, isNull);
      await clock.seconds(3600);
      expect((tv.last as PairingFailed).shown, isA<PairingCodeShown>());
    });
  });

  test('no toString shows a code, a token or what the host sent', () async {
    final secrets = [
      token,
      offer,
      'ABC123',
      'M4T7',
      'the-session-secret',
      'ana',
    ];
    final said = <Object>[];
    var down = false;
    host.answer(
      poll: () => down ? throw Exception('failed with $token') : approved(),
    );
    final tv = await television();
    down = true;
    await clock.seconds(3);
    down = false;
    await clock.seconds(30);
    final phone = await telephone();
    await clock.seconds(3);
    said
      ..addAll(tv.states)
      ..addAll(phone.states)
      ..addAll(host.requests)
      ..add(Asked.fromData(asked()))
      ..add(Asked.fromData(taken()))
      ..add(Asking.fromData(asked()))
      ..add(Polled.fromData(approved()))
      ..add(readPairingLink(pairingLink('https://host/', offer))!)
      ..add(readPairingLink(pairingLink('https://host/', 'ABC123'))!);
    for (final reply in [
      {...asked(), 'ends': token},
      {...asked(), 'kind': token},
      {...taken(), 'again_s': 'M4T7'},
    ]) {
      expect(() => Asking.fromData(reply), throwsA(isA<PairingReplyError>()));
      try {
        Asking.fromData(reply);
      } on PairingReplyError catch (error) {
        said.add(error);
      }
    }
    expect(said.whereType<PairingFailed>(), isNotEmpty);
    expect(said.whereType<PairingSignedIn>(), hasLength(2));
    for (final one in said) {
      for (final secret in secrets) {
        expect('$one', isNot(contains(secret)), reason: '${one.runtimeType}');
      }
    }
  });
}
