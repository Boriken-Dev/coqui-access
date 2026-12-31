/// The signed-in person's side, against a host and a clock a test moves by hand.
library;

import 'dart:async';

import 'package:coqui_access/pairing.dart';
import 'package:test/test.dart';

import 'support/fake.dart' show FakeClock, Watched, offer;

const id = 'cccccccccccccccccccccccccccccccc';

Map<String, Object?> offered({int leftS = 300}) => {
  'id': id,
  'offer': offer,
  'ends': 1700000300,
  'left_s': leftS,
};

Map<String, Object?> seen(
  String state, {
  String device = 'Living room',
  String? compare,
  int leftS = 300,
}) => {
  'id': id,
  'device': device,
  'address': '192.0.2.7',
  'compare': ?compare,
  'made': 1700000000,
  'ends': 1700000300,
  'left_s': leftS,
  'state': state,
};

Map<String, Object?> found([String state = 'waiting', int leftS = 300]) => {
  'kind': 'found',
  'code': 'ABC123',
  ...seen(state, leftS: leftS),
};

/// An offer a device took.
Map<String, Object?> taken([String state = 'waiting']) =>
    seen(state, device: 'Telephone', compare: 'M4T7');

/// An offer nobody took.
Map<String, Object?> untaken() => seen('waiting', device: '');

/// Answers what [respond] says, and keeps what was asked and when.
final class FakePage {
  FakePage(this.clock);

  final FakeClock clock;
  final requests = <PairingApproverRequest>[];
  final times = <Duration>[];
  FutureOr<Object?> Function(PairingApproverRequest request) respond = (_) =>
      throw StateError('no answer scripted');

  Future<Object?> send(PairingApproverRequest request) async {
    requests.add(request);
    times.add(clock.elapsed());
    return respond(request);
  }

  int count(PairingApproverCall call) =>
      requests.where((r) => r.call == call).length;

  /// The moments, in seconds, at which [call] was sent.
  List<int> at(PairingApproverCall call) => [
    for (var i = 0; i < requests.length; i++)
      if (requests[i].call == call) times[i].inSeconds,
  ];

  /// An ordinary host: what each route answers.
  void answer({
    Object? Function()? find,
    Object? Function()? offer,
    Object? Function()? request,
    Object? Function()? approve,
  }) {
    respond = (sent) => switch (sent.call) {
      PairingApproverCall.find => (find ?? () => found())(),
      PairingApproverCall.offer => (offer ?? () => offered())(),
      PairingApproverCall.request => (request ?? () => seen('waiting'))(),
      PairingApproverCall.approve ||
      PairingApproverCall.deny => (approve ?? () => true)(),
    };
  }
}

void main() {
  late FakeClock clock;
  late FakePage host;
  late PairingApprover approver;

  setUp(() {
    clock = FakeClock();
    host = FakePage(clock)..answer();
    approver = PairingApprover(send: host.send, clock: clock);
  });

  Future<Watched<PairingApproverState>> watch(
    Stream<PairingApproverState> stream,
  ) async {
    final watched = Watched(stream);
    await clock.advance(Duration.zero);
    return watched;
  }

  Future<Watched<PairingApproverState>> finding() =>
      watch(approver.find(' abc-123 '));

  Future<Watched<PairingApproverState>> offering() {
    host.answer(request: untaken);
    return watch(approver.offer());
  }

  group('a typed code', () {
    test('sends nothing until it is listened to', () async {
      approver
        ..find('ABC123')
        ..offer();
      await clock.seconds(10);
      expect(host.requests, isEmpty);
    });

    test('is sent as typed and shows who asks', () async {
      final page = await finding();
      expect(host.requests.single.call, PairingApproverCall.find);
      expect(host.requests.single.body, {'code': ' abc-123 '});
      final asks = page.last as PairingDeviceShown;
      expect(asks.request.device, 'Living room');
      expect(asks.request.address, '192.0.2.7');
      expect(asks.request.code, 'ABC123');
      expect(asks.until, clock.start.add(const Duration(seconds: 300)));
    });

    test('that stands for nothing ends the stream', () async {
      host.answer(find: () => {'kind': 'not_found'});
      final page = await finding();
      expect(page.states, [isA<PairingNotFound>()]);
      expect(page.done, isTrue);
      expect(clock.pending, 0);
    });

    test('says how long codes are not looked at', () async {
      host.answer(
        find: () => {
          'kind': 'refused',
          'clears_in': [840, 0],
        },
      );
      final page = await finding();
      expect(
        (page.last as PairingLookupRefused).againIn,
        const Duration(seconds: 840),
      );
      expect(page.done, isTrue);
      expect(host.requests, hasLength(1));
    });

    test('is followed to signed in, and then nothing is asked', () async {
      final answers = [
        seen('waiting'),
        seen('approved'),
        seen('approved'),
        seen('fetched'),
        seen('signed_in'),
      ];
      host.answer(request: () => answers.removeAt(0));
      final page = await finding();
      await clock.seconds(600);
      expect(host.at(PairingApproverCall.request), [3, 6, 9, 12, 15]);
      expect(host.requests.last.body, {'id': id});
      expect(page.states, [
        isA<PairingDeviceShown>(),
        isA<PairingApproved>(),
        isA<PairingFetched>(),
        isA<PairingDeviceSignedIn>(),
      ]);
      expect(page.done, isTrue);
      expect(clock.pending, 0);
    });

    test('of a request approved before shows that', () async {
      host.answer(
        find: () => found('approved'),
        request: () => seen('signed_in'),
      );
      final page = await finding();
      await clock.seconds(3);
      expect(page.states, [
        isA<PairingApproved>(),
        isA<PairingDeviceSignedIn>(),
      ]);
    });

    for (final (name, reply, state) in [
      ('denied', seen('denied'), isA<PairingRequestDenied>()),
      ('ended', seen('ended'), isA<PairingRequestEnded>()),
      ('gone', null, isA<PairingRequestEnded>()),
    ]) {
      test('stops at a request that is $name', () async {
        host.answer(request: () => reply);
        final page = await finding();
        await clock.seconds(600);
        expect(page.last, state);
        expect(page.done, isTrue);
        expect(host.count(PairingApproverCall.request), 1);
        expect(clock.pending, 0);
      });
    }
  });

  group('an offer', () {
    test('is shown until a device takes it', () async {
      final page = await offering();
      expect(host.requests.single.body, isEmpty);
      final shown = page.last as PairingOfferShown;
      expect(shown.offer, offer);
      expect(shown.until, clock.start.add(const Duration(seconds: 300)));
      await clock.seconds(6);
      expect(page.states, hasLength(1), reason: 'nobody took it');

      host.answer(request: taken);
      await clock.seconds(3);
      final asks = page.last as PairingDeviceShown;
      expect(asks.request.device, 'Telephone');
      expect(asks.request.compare, 'M4T7');
      expect(asks.until, shown.until);
      await clock.seconds(6);
      expect(page.states, hasLength(2));
    });

    test('that ends is asked about once more and not made again', () async {
      host.answer(offer: () => offered(leftS: 10), request: untaken);
      final page = await watch(approver.offer());
      await clock.seconds(600);
      expect(host.at(PairingApproverCall.request), [3, 6, 9, 10]);
      expect(page.states, [
        isA<PairingOfferShown>(),
        isA<PairingRequestEnded>(),
      ]);
      expect(page.done, isTrue);
      expect(host.count(PairingApproverCall.offer), 1);
      expect(clock.pending, 0);
    });

    test('learns at its end of a sign-in just before it', () async {
      final answers = [taken(), taken('signed_in')];
      host.answer(
        offer: () => offered(leftS: 4),
        request: () => answers.removeAt(0),
      );
      final page = await watch(approver.offer());
      await clock.seconds(600);
      expect(host.at(PairingApproverCall.request), [3, 4]);
      expect(page.last, isA<PairingDeviceSignedIn>());
    });

    test('fetched and never signed in closes at the end as that', () async {
      host.answer(
        offer: () => offered(leftS: 7),
        request: () => taken('fetched'),
      );
      final page = await watch(approver.offer());
      await clock.seconds(600);
      expect(page.states, [isA<PairingOfferShown>(), isA<PairingFetched>()]);
      expect(page.done, isTrue);
      expect(clock.pending, 0);
    });

    test('taken without a code to compare is not shown', () async {
      host.answer(request: () => seen('waiting', device: 'Telephone'));
      final page = await watch(approver.offer());
      await clock.seconds(3);
      final failed = page.last as PairingApproverFailed;
      expect(failed.error, isA<PairingReplyError>());
      expect(failed.shown, isA<PairingOfferShown>());
    });
  });

  group('approving', () {
    Future<PairingDeviceShown> asked() async =>
        (await finding()).last as PairingDeviceShown;

    test('sends the request the person was shown', () async {
      final shown = await asked();
      expect(await approver.approve(shown.request), isTrue);
      expect(host.requests.last.call, PairingApproverCall.approve);
      expect(host.requests.last.body, found()..remove('kind'));
      expect(await approver.deny(shown.request), isTrue);
      expect(host.requests.last.call, PairingApproverCall.deny);
      expect(host.requests.last.body, found()..remove('kind'));
    });

    test('keeps to that request when another has its place', () async {
      final shown = await asked();
      host.answer(
        find: () => {...found(), 'id': 'd' * 32, 'device': 'Another'},
      );
      await finding();
      await approver.approve(shown.request);
      expect(host.requests.last.body['id'], id);
      expect(host.requests.last.body['device'], 'Living room');
    });

    test('answers whether it was still possible', () async {
      final shown = await asked();
      host.answer(approve: () => false);
      expect(await approver.approve(shown.request), isFalse);
      expect(await approver.deny(shown.request), isFalse);
    });

    test('hands on what the sender threw, and sends once', () async {
      final shown = await asked();
      final notSignedIn = StateError('not signed in');
      host.respond = (_) => throw notSignedIn;
      await expectLater(
        approver.approve(shown.request),
        throwsA(same(notSignedIn)),
      );
      await expectLater(
        approver.deny(shown.request),
        throwsA(same(notSignedIn)),
      );
      expect(host.count(PairingApproverCall.approve), 1);
      expect(host.count(PairingApproverCall.deny), 1);
    });

    test('takes no other reply for a yes', () async {
      final shown = await asked();
      host.answer(approve: () => {'ok': true});
      await expectLater(
        approver.approve(shown.request),
        throwsA(isA<PairingReplyError>()),
      );
    });
  });

  group('a request that fails', () {
    test('is told with the sender\'s error, and waits longer', () async {
      final notSignedIn = StateError('not signed in');
      host.respond = (_) => throw notSignedIn;
      final page = await watch(approver.offer());
      await clock.seconds(63);
      expect(host.at(PairingApproverCall.offer), [0, 1, 3, 7, 15, 31, 63]);
      final failed = page.states.cast<PairingApproverFailed>();
      expect(failed.map((s) => s.error), everyElement(same(notSignedIn)));
      expect(failed.map((s) => s.shown), everyElement(isNull));
    });

    test('keeps what is on the screen, and shows it again after', () async {
      final page = await finding();
      final shown = page.last;
      var down = true;
      host.answer(
        request: () => down ? throw Exception('no network') : seen('waiting'),
      );
      await clock.seconds(3 + 3 + 6);
      expect(host.at(PairingApproverCall.request), [3, 6, 12]);
      final failed = page.states.skip(1).cast<PairingApproverFailed>();
      expect(failed.map((s) => s.retryIn.inSeconds), [3, 6, 12]);
      expect(failed.map((s) => s.shown), everyElement(same(shown)));
      down = false;
      await clock.seconds(12);
      expect(page.last, same(shown));
      await clock.seconds(3);
      expect(page.states, hasLength(5), reason: 'once');
    });

    test('is never waited for past the end', () async {
      host.answer(
        offer: () => offered(leftS: 20),
        request: () => throw Exception('no network'),
      );
      final page = await watch(approver.offer());
      await clock.seconds(600);
      expect(host.at(PairingApproverCall.request), [3, 6, 12, 20]);
      expect(page.last, isA<PairingRequestEnded>());
      expect(page.done, isTrue);
      final failed = page.states.whereType<PairingApproverFailed>().toList();
      expect(failed.map((s) => s.retryIn.inSeconds), [3, 6, 8]);
      expect(clock.pending, 0);
    });

    test('includes a reply that cannot be read', () async {
      final answers = <Object?>[
        'not a map',
        {'kind': 'something else'},
        {...found(), 'code': null},
        {...found(), 'state': 'something else'},
        found(),
      ];
      host.answer(find: () => answers.removeAt(0));
      final page = await finding();
      await clock.seconds(15);
      expect(
        page.states.take(4).map((s) => (s as PairingApproverFailed).error),
        everyElement(isA<PairingReplyError>()),
      );
      expect(page.last, isA<PairingDeviceShown>());
    });
  });

  group('cancelling', () {
    test('stops every timer and sends nothing', () async {
      final page = await offering();
      await clock.seconds(3);
      await page.subscription.cancel();
      await clock.seconds(600);
      expect(host.requests, hasLength(2), reason: 'offer, request');
      expect(clock.pending, 0);
    });

    test('while a request is on its way says nothing more', () async {
      final reply = Completer<Object?>();
      host.answer(request: () => reply.future);
      final page = await finding();
      await clock.seconds(3);
      await page.subscription.cancel();
      reply.complete(seen('signed_in'));
      await clock.seconds(600);
      expect(page.states, hasLength(1));
      expect(clock.pending, 0);
    });

    test('while the offer is on its way asks nothing about it', () async {
      final reply = Completer<Object?>();
      host.answer(offer: () => reply.future);
      final page = await watch(approver.offer());
      await page.subscription.cancel();
      reply.complete(offered());
      await clock.seconds(600);
      expect(host.requests, hasLength(1));
      expect(page.states, isEmpty);
      expect(clock.pending, 0);
    });

    test('while requests fail stops asking', () async {
      host.respond = (_) => throw Exception('no network');
      final page = await finding();
      await page.subscription.cancel();
      await clock.seconds(600);
      expect(host.requests, hasLength(1));
      expect(clock.pending, 0);
    });
  });

  test('asks no more often than once a second', () async {
    approver = PairingApprover(
      send: host.send,
      clock: clock,
      every: Duration.zero,
    );
    await finding();
    await clock.seconds(3);
    expect(host.at(PairingApproverCall.request), [1, 2, 3]);
  });

  test('counts from left_s, never from ends', () async {
    host.answer(
      offer: () => {...offered(leftS: 30), 'ends': 0},
      request: untaken,
    );
    final page = await watch(approver.offer());
    expect(
      (page.last as PairingOfferShown).until,
      clock.start.add(const Duration(seconds: 30)),
    );
    await clock.seconds(29);
    expect(page.done, isFalse);
  });

  test('no toString shows an offer, a code or a device', () async {
    const secrets = [offer, 'ABC123', 'M4T7', 'Living room', '192.0.2.7'];
    final page = await finding();
    final shown = (page.last as PairingDeviceShown).request;
    await approver.approve(shown);
    var down = false;
    host.answer(
      request: () =>
          down ? throw Exception('failed with $offer') : taken('signed_in'),
    );
    final offeredPage = await watch(approver.offer());
    down = true;
    await clock.seconds(3);
    down = false;
    await clock.seconds(30);
    final said = <Object>[
      ...page.states,
      ...offeredPage.states,
      ...host.requests,
      shown,
      Offered.fromData(offered()),
      Lookup.fromData(found()),
      ShownRequest.fromData(taken()),
    ];
    for (final reply in [
      {...taken(), 'state': offer},
      {...taken(), 'made': 'M4T7'},
    ]) {
      try {
        ShownRequest.fromData(reply);
        fail('read a reply it should not');
      } on PairingReplyError catch (error) {
        said.add(error);
      }
    }
    expect(said.whereType<PairingApproverFailed>(), isNotEmpty);
    expect(said.whereType<PairingDeviceSignedIn>(), isNotEmpty);
    for (final one in said) {
      for (final secret in secrets) {
        expect('$one', isNot(contains(secret)), reason: '${one.runtimeType}');
      }
    }
  });
}
