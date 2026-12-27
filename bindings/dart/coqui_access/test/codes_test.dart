import 'package:coqui_access/pairing.dart';
import 'package:test/test.dart';

import 'support/fake.dart' show offer;

void main() {
  test('a code is split in groups for a screen', () {
    expect(formatPairingCode('ABC123'), 'ABC-123');
    expect(formatPairingCode('ABCD1234'), 'ABCD-1234');
    expect(formatPairingCode('ABCDE'), 'ABC-DE');
    expect(formatPairingCode('ABCD123'), 'ABCD-123');
    expect(formatPairingCode('ABCDE1234'), 'ABC-DE1-234');
    expect(formatPairingCode('M4T7'), 'M4T7');
    expect(formatPairingCode(''), '');
  });

  String? code(String link) => switch (readPairingLink(link)) {
    ScannedCode(:final code) => code,
    _ => null,
  };

  String? offered(String link) => switch (readPairingLink(link)) {
    ScannedOffer(:final offer) => offer,
    _ => null,
  };

  test('a scanned link gives its code or offer back, by its name', () {
    expect(code('https://host/pair#code=ABC123'), 'ABC123');
    expect(code('https://host/#/pair?from=tv&code=ABC123'), 'ABC123');
    expect(code('https://host/#/pair?code=OLD&code=ABC123'), 'ABC123');
    expect(code('https://host/#code=ABC123&more=1'), 'ABC123');
    expect(offered('https://host/pair#offer=xyz'), 'xyz');
    expect(offered('https://host/pair#offer=ABC123'), 'ABC123');
    expect(code('https://host/pair#code=$offer'), offer);
    expect(offered(pairingOfferLink('https://host/#/pair', offer)), offer);
  });

  test('a link carrying neither is nothing', () {
    for (final link in [
      'https://host/pair',
      'https://host/pair?code=ABC123',
      'https://host/pair#',
      'https://host/pair#code=',
      'https://host/pair#postcode=ABC123',
      'https://host/pair#code=${'A' * 257}',
      'not a link',
    ]) {
      expect(readPairingLink(link), isNull, reason: link);
    }
  });
}
