/// The package against a host built from the Rust kit, over HTTP on
/// 127.0.0.1, in real time.
library;

import 'dart:async';
import 'dart:convert';

import 'package:coqui_access/pairing.dart';
import 'package:http/http.dart' as http;
import 'package:stream_channel/stream_channel.dart';
import 'package:test/test.dart';

/// The example server, and the signed-in person's side of it.
final class Host {
  Host._(this._channel, this._events, this.url, this._session);

  static Future<Host> start([List<String> options = const []]) async {
    final channel = spawnHybridUri(
      'support/server.dart',
      message: ['--again', '1', ...options],
    );
    final events = StreamIterator(channel.stream);
    await events.moveNext();
    final hello = events.current as Map;
    if (hello['error'] case final String error) fail(error);
    final host = Host._(
      channel,
      events,
      Uri.parse(hello['url'] as String),
      hello['session'] as String,
    );
    addTearDown(host.stop);
    return host;
  }

  final StreamChannel<Object?> _channel;
  final StreamIterator<Object?> _events;
  final Uri url;
  final String _session;
  var _stopped = false;

  Future<void> stop() async {
    if (_stopped) return;
    _stopped = true;
    _channel.sink.add('stop');
    await _events.moveNext();
    await _events.cancel();
  }

  Future<Object?> post(String path, Object? body, [String? bearer]) async {
    final reply = await http
        .post(
          url.resolve(path),
          headers: {
            'content-type': 'application/json',
            if (bearer != null) 'authorization': 'Bearer $bearer',
          },
          body: jsonEncode(body),
        )
        .timeout(const Duration(seconds: 10));
    if (reply.statusCode != 200) {
      throw Exception('$path answered ${reply.statusCode}');
    }
    return jsonDecode(reply.body);
  }

  /// What an application gives the package.
  Future<Object?> send(PairingRequest request) =>
      post('/pairing/${request.call.name}', request.body);

  /// A route of the signed-in person.
  Future<Object?> person(String route, Object? body) =>
      post('/pairing/$route', body, _session);

  /// What the approving page gives the package.
  Future<Object?> approve(PairingApproverRequest request) =>
      person(request.call.name, request.body);

  /// The request a typed code stands for, `null` when there is none.
  Future<Map<String, Object?>?> find(String code) async {
    final found = await person('find', {'code': code}) as Map<String, Object?>;
    return found['kind'] == 'found' ? found : null;
  }

  Future<Map<String, Object?>?> request(Object? id) async =>
      await person('request', {'id': id}) as Map<String, Object?>?;

  Future<Object?> whoami(PairingSignedIn signedIn) =>
      post('/whoami', {}, signedIn.reply['session'] as String);
}

/// The next state of [states], which must be a [T].
Future<T> next<T>(StreamIterator<Object> states) async {
  expect(await states.moveNext(), isTrue, reason: 'the stream ended');
  expect(states.current, isA<T>());
  return states.current as T;
}

StreamIterator<S> listen<S>(Stream<S> stream) {
  final states = StreamIterator(stream);
  addTearDown(states.cancel);
  return states;
}

/// Reads an approving page's states up to the one that says the device signed
/// in; a poll may or may not catch the steps before it.
Future<PairingDeviceSignedIn> signedInOnThePage(
  StreamIterator<PairingApproverState> page,
) async {
  while (await page.moveNext()) {
    switch (page.current) {
      case final PairingDeviceSignedIn done:
        expect(await page.moveNext(), isFalse);
        return done;
      case PairingApproved() || PairingFetched():
        break;
      case final other:
        fail('before signed in the page said $other');
    }
  }
  fail('the page never heard the device signed in');
}

void main() {
  test('a television shows a code, is approved and signs in', () async {
    final host = await Host.start();
    final tv = listen(Pairing(send: host.send).ask('Living room'));
    final before = DateTime.now();
    final shown = await next<PairingCodeShown>(tv);
    expect(shown.code, hasLength(6));
    final left = shown.until.difference(before);
    expect(left.inSeconds, inInclusiveRange(295, 310));

    // The person types what the screen says.
    final request = await host.find(formatPairingCode(shown.code));
    expect(request!['device'], 'Living room');
    expect(await host.person('approve', request), isTrue);

    final signedIn = await next<PairingSignedIn>(tv);
    expect(signedIn.reply.keys, unorderedEquals(['kind', 'session']));
    expect(await host.whoami(signedIn), {
      'person': 'ana',
      'device': 'Living room',
    });
    expect((await host.request(request['id']))!['state'], 'signed_in');
    expect(await tv.moveNext(), isFalse);
  });

  test('a television that is refused stops', () async {
    final host = await Host.start();
    final tv = listen(Pairing(send: host.send).ask('Living room'));
    final shown = await next<PairingCodeShown>(tv);
    expect(await host.person('deny', await host.find(shown.code)), isTrue);
    await next<PairingDenied>(tv);
    expect(await tv.moveNext(), isFalse);
  });

  test('cancelling tells the host', () async {
    final host = await Host.start();
    final tv = listen(Pairing(send: host.send).ask('Living room'));
    final shown = await next<PairingCodeShown>(tv);
    final id = (await host.find(shown.code))!['id'];
    await tv.cancel();
    var state = '';
    for (var tries = 0; tries < 100 && state != 'ended'; tries++) {
      await Future<void>.delayed(const Duration(milliseconds: 50));
      state = (await host.request(id))!['state'] as String;
    }
    expect(state, 'ended');
    expect(await host.find(shown.code), isNull);
  });

  test('a code that ends is followed by a new one', () async {
    final host = await Host.start(['--lasts', '3']);
    final tv = listen(Pairing(send: host.send).ask('Living room'));
    final first = await next<PairingCodeShown>(tv);
    final second = await next<PairingCodeShown>(tv);
    expect(second.code, isNot(first.code));
    expect((await host.find(second.code))!['device'], 'Living room');
  });

  test('a host that holds all it may says when to come back', () async {
    final host = await Host.start(['--waiting-most', '1', '--no-address']);
    final pairing = Pairing(send: host.send);
    final first = listen(pairing.ask('First'));
    await next<PairingCodeShown>(first);
    final second = listen(pairing.ask('Second'));
    final full = await next<PairingFull>(second);
    expect(full.againIn.inSeconds, inInclusiveRange(1, 60));
  });

  group('a telephone', () {
    /// The offer as the telephone's camera gets it, through the QR code.
    Future<(String, Object?)> offered(Host host) async {
      final made = await host.person('offer', {}) as Map<String, Object?>;
      final link = pairingOfferLink(
        'https://host.example/pair',
        made['offer']! as String,
      );
      final scanned = readPairingLink(link) as ScannedOffer;
      return (scanned.offer, made['id']);
    }

    test('takes an offer, is compared and signs in', () async {
      final host = await Host.start();
      final (offer, id) = await offered(host);
      final phone = listen(Pairing(send: host.send).take(offer, 'Telephone'));
      final shown = await next<PairingCompareShown>(phone);
      expect(shown.until.isAfter(DateTime.now()), isTrue);
      final request = await host.request(id);
      expect(request!['device'], 'Telephone');
      expect(request['compare'], shown.compare);
      expect(await host.person('approve', request), isTrue);
      final signedIn = await next<PairingSignedIn>(phone);
      expect(await host.whoami(signedIn), {
        'person': 'ana',
        'device': 'Telephone',
      });
      expect(await phone.moveNext(), isFalse);
    });

    test('finds an offer already taken', () async {
      final host = await Host.start();
      final (offer, id) = await offered(host);
      final pairing = Pairing(send: host.send);
      final first = listen(pairing.take(offer, 'Telephone'));
      await next<PairingCompareShown>(first);
      final second = listen(pairing.take(offer, 'Another'));
      await next<PairingOfferNotTaken>(second);
      expect(await second.moveNext(), isFalse);
      // The person refuses it on the page, and the first telephone hears it.
      expect(await host.person('deny', await host.request(id)), isTrue);
      await next<PairingDenied>(first);
    });
  });

  group('both sides of the package', () {
    PairingApprover approver(Host host) =>
        PairingApprover(send: host.approve, every: const Duration(seconds: 1));

    test('a television is found by its link and signs in', () async {
      final host = await Host.start();
      final tv = listen(Pairing(send: host.send).ask('Living room'));
      final shown = await next<PairingCodeShown>(tv);
      final link = pairingLink('https://host.example/pair', shown.code);
      final scanned = readPairingLink(link) as ScannedCode;

      final pages = approver(host);
      final page = listen(pages.find(scanned.code));
      final asks = await next<PairingDeviceShown>(page);
      expect(asks.request.device, 'Living room');
      expect(asks.request.address, '127.0.0.1');
      expect(asks.request.code, shown.code);
      expect(asks.until.isAfter(DateTime.now()), isTrue);
      expect(await pages.approve(asks.request), isTrue);
      expect(await pages.approve(asks.request), isFalse, reason: 'once');

      final signedIn = await next<PairingSignedIn>(tv);
      expect(await host.whoami(signedIn), {
        'person': 'ana',
        'device': 'Living room',
      });
      final done = await signedInOnThePage(page);
      expect(done.request.id, asks.request.id);
    });

    test('a code is typed in any grouping and case', () async {
      final host = await Host.start();
      final tv = listen(Pairing(send: host.send).ask('Living room'));
      final shown = await next<PairingCodeShown>(tv);
      final typed =
          ' ${formatPairingCode(shown.code).toLowerCase().split('').join(' ')} ';
      final page = listen(approver(host).find(typed));
      final asks = await next<PairingDeviceShown>(page);
      expect(asks.request.code, shown.code);
    });

    test('a telephone takes the offer, is compared and signs in', () async {
      final host = await Host.start();
      final pages = approver(host);
      final page = listen(pages.offer());
      final offered = await next<PairingOfferShown>(page);
      final link = pairingOfferLink('https://host.example/pair', offered.offer);
      final scanned = readPairingLink(link) as ScannedOffer;

      final phone = listen(
        Pairing(send: host.send).take(scanned.offer, 'Telephone'),
      );
      final compare = await next<PairingCompareShown>(phone);
      final asks = await next<PairingDeviceShown>(page);
      expect(asks.request.device, 'Telephone');
      expect(asks.request.address, '127.0.0.1');
      expect(asks.request.compare, compare.compare);
      expect(await pages.approve(asks.request), isTrue);

      final signedIn = await next<PairingSignedIn>(phone);
      expect(await host.whoami(signedIn), {
        'person': 'ana',
        'device': 'Telephone',
      });
      await signedInOnThePage(page);
    });

    test('a television that is refused', () async {
      final host = await Host.start();
      final tv = listen(Pairing(send: host.send).ask('Living room'));
      final shown = await next<PairingCodeShown>(tv);
      final pages = approver(host);
      final page = listen(pages.find(shown.code));
      final asks = await next<PairingDeviceShown>(page);
      expect(await pages.deny(asks.request), isTrue);
      await next<PairingDenied>(tv);
      await next<PairingRequestDenied>(page);
      expect(await page.moveNext(), isFalse);
      expect(await pages.approve(asks.request), isFalse);
    });

    test('a television that gave up is not approved', () async {
      final host = await Host.start();
      final tv = listen(Pairing(send: host.send).ask('Living room'));
      final shown = await next<PairingCodeShown>(tv);
      final pages = approver(host);
      final page = listen(pages.find(shown.code));
      final asks = await next<PairingDeviceShown>(page);
      await tv.cancel();
      await next<PairingRequestEnded>(page);
      expect(await page.moveNext(), isFalse);
      expect(await pages.approve(asks.request), isFalse);
    });

    test('a wrong code, and too many of them', () async {
      final host = await Host.start();
      final pages = approver(host);
      for (var tries = 0; tries < 5; tries++) {
        final page = listen(pages.find('000-000'));
        await next<PairingNotFound>(page);
        expect(await page.moveNext(), isFalse);
      }
      final page = listen(pages.find('000-000'));
      final refused = await next<PairingLookupRefused>(page);
      expect(refused.againIn.inSeconds, inInclusiveRange(1, 900));
      expect(await page.moveNext(), isFalse);
    });

    test('an offer that ends, and a device that is late for it', () async {
      final host = await Host.start(['--lasts', '3']);
      final page = listen(approver(host).offer());
      final offered = await next<PairingOfferShown>(page);
      await next<PairingRequestEnded>(page);
      expect(await page.moveNext(), isFalse, reason: 'no new offer by itself');
      final phone = listen(
        Pairing(send: host.send).take(offered.offer, 'Telephone'),
      );
      await next<PairingOfferNotTaken>(phone);
    });

    test('a second device that is late', () async {
      final host = await Host.start();
      final pages = approver(host);
      final page = listen(pages.offer());
      final offered = await next<PairingOfferShown>(page);
      final pairing = Pairing(send: host.send);
      final first = listen(pairing.take(offered.offer, 'Telephone'));
      await next<PairingCompareShown>(first);
      final second = listen(pairing.take(offered.offer, 'Another'));
      await next<PairingOfferNotTaken>(second);
      final asks = await next<PairingDeviceShown>(page);
      expect(asks.request.device, 'Telephone');
      // The person refuses it on the page, and the first telephone hears it.
      expect(await pages.deny(asks.request), isTrue);
      await next<PairingDenied>(first);
      await next<PairingRequestDenied>(page);
    });

    test('a person who is not signed in hears the sender', () async {
      final host = await Host.start();
      final pages = PairingApprover(
        send: (request) =>
            host.post('/pairing/${request.call.name}', request.body),
      );
      final page = listen(pages.offer());
      final failed = await next<PairingApproverFailed>(page);
      expect('${failed.error}', contains('answered 401'));
      expect(failed.shown, isNull);
    });
  });

  test('a host that is not there is told and tried again', () async {
    final host = await Host.start();
    await host.stop();
    final tv = listen(Pairing(send: host.send).ask('Living room'));
    final first = await next<PairingFailed>(tv);
    final second = await next<PairingFailed>(tv);
    expect((first.retryIn.inSeconds, second.retryIn.inSeconds), (1, 2));
  });
}
