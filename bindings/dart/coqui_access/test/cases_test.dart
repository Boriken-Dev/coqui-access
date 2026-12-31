/// The cases `crates/coqui-access-kit/tests/pairing_cases.rs` writes from the
/// Rust types: what this package reads is what the kit writes.
library;

import 'dart:convert';

import 'package:coqui_access/pairing.dart';
import 'package:test/test.dart';

Future<Map<String, Object?>> _cases() async {
  final channel = spawnHybridUri(
    'support/read_file.dart',
    message: 'test/pairing_cases.json',
  );
  final text = await channel.stream.first as String;
  return jsonDecode(text) as Map<String, Object?>;
}

void main() {
  late Map<String, Object?> cases;
  setUpAll(() async => cases = await _cases());

  Iterable<Map<String, Object?>> answers(String call) =>
      (cases['answers'] as List).cast<Map<String, Object?>>().where(
        (c) => c['call'] == call,
      );

  test('every case is of a call this reads', () {
    final read = [
      for (final call in ['ask', 'take', 'poll', 'offer', 'find', 'request'])
        ...answers(call),
    ];
    expect(read, hasLength((cases['answers'] as List).length));
  });

  test('ask: asked and full', () {
    final seen = <Type>{};
    for (final c in answers('ask')) {
      final reply = c['reply'] as Map<String, Object?>;
      final asking = Asking.fromData(reply);
      seen.add(asking.runtimeType);
      switch (asking) {
        case AskingAsked(:final asked):
          expect(asked.token, reply['token']);
          expect(asked.code, reply['code']);
          expect(asked.code, isNotNull);
          expect(asked.compare, isNull);
          expect(asked.ends, reply['ends']);
          expect(asked.againS, reply['again_s']);
          expect(asked.leftS, reply['left_s']);
        case AskingFull(:final againIn):
          expect(againIn, Duration(seconds: c['again_in_s'] as int));
      }
    }
    expect(seen, {AskingAsked, AskingFull});
  });

  test('take: an offer taken, and none to take', () {
    var taken = 0, none = 0;
    for (final c in answers('take')) {
      final reply = c['reply'] as Map<String, Object?>?;
      if (reply == null) {
        none++;
        continue;
      }
      taken++;
      final asked = Asked.fromData(reply, 'take');
      expect(asked.code, isNull);
      expect(asked.compare, reply['compare']);
      expect(asked.compare, isNotNull);
      expect(asked.token, reply['token']);
      expect(asked.leftS, reply['left_s']);
    }
    expect((taken, none), (1, 1));
  });

  test('poll: every kind', () {
    final seen = <Type>{};
    for (final c in answers('poll')) {
      final reply = c['reply'] as Map<String, Object?>;
      final polled = Polled.fromData(reply);
      seen.add(polled.runtimeType);
      switch (polled) {
        case PolledWaiting(:final ends, :final againS, :final leftS):
          expect(
            (ends, againS, leftS),
            (reply['ends'], reply['again_s'], reply['left_s']),
          );
        case PolledApproved(reply: final kept):
          expect(kept, same(reply));
        case PolledDenied() || PolledGone():
          break;
      }
    }
    expect(seen, {PolledWaiting, PolledApproved, PolledDenied, PolledGone});
  });

  test('offer: what is shown to a device', () {
    final reply = answers('offer').single['reply'] as Map<String, Object?>;
    final offered = Offered.fromData(reply);
    expect(
      (offered.id, offered.offer, offered.ends, offered.leftS),
      (reply['id'], reply['offer'], reply['ends'], reply['left_s']),
    );
  });

  // What `approve` sends is the request as the host wrote it.
  void expectSent(ShownRequest request, Map<String, Object?> reply) {
    expect(request.data, {...reply}..remove('kind'));
  }

  test('find: found, not found and refused', () {
    final seen = <Type>{};
    for (final c in answers('find')) {
      final reply = c['reply'] as Map<String, Object?>;
      final lookup = Lookup.fromData(reply);
      seen.add(lookup.runtimeType);
      switch (lookup) {
        case LookupFound(:final request):
          expect(request.code, reply['code']);
          expect(request.code, isNotNull);
          expect(request.address, reply['address']);
          expectSent(request, reply);
        case LookupNotFound():
          break;
        case LookupRefused(:final clearsIn):
          expect(clearsIn, Duration(seconds: c['clears_in_s'] as int));
      }
    }
    expect(seen, {LookupFound, LookupNotFound, LookupRefused});
  });

  test('request: every state, taken and not, and none', () {
    final seen = <RequestState>{};
    var none = 0;
    for (final c in answers('request')) {
      final reply = c['reply'] as Map<String, Object?>?;
      if (reply == null) {
        none++;
        continue;
      }
      final request = ShownRequest.fromData(reply);
      seen.add(request.state);
      expect(
        (request.id, request.device, request.address, request.compare),
        (reply['id'], reply['device'], reply['address'], reply['compare']),
      );
      expect(
        (request.made, request.ends, request.leftS),
        (reply['made'], reply['ends'], reply['left_s']),
      );
      expectSent(request, reply);
    }
    expect(seen, RequestState.values.toSet());
    expect(none, 1);
  });

  test('links are made as the kit makes them, and read back', () {
    final links = (cases['links'] as List).cast<Map<String, Object?>>();
    var codes = 0, offers = 0;
    for (final c in links) {
      final page = c['page'] as String;
      final link = c['link'] as String;
      final read = readPairingLink(link);
      switch (c) {
        case {'code': final String carried}:
          codes++;
          expect(pairingLink(page, carried), link, reason: page);
          expect((read as ScannedCode).code, carried, reason: link);
        case {'offer': final String carried}:
          offers++;
          expect(pairingOfferLink(page, carried), link, reason: page);
          expect((read as ScannedOffer).offer, carried, reason: link);
        default:
          fail('a link case carrying neither: $c');
      }
    }
    expect(codes, greaterThan(5));
    expect(offers, codes);
  });
}
