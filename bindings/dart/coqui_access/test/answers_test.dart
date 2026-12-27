import 'package:coqui_access/pairing.dart';
import 'package:test/test.dart';

import 'support/fake.dart';

void main() {
  test("a whole number that a browser's JSON reader made a double", () {
    final read = Asked.fromData({
      ...asked(),
      'ends': 1700000300.0,
      'again_s': 3.0,
      'left_s': 299.0,
    });
    expect((read.ends, read.againS, read.leftS), (1700000300, 3, 299));
    final full = Asking.fromData({
      'kind': 'full',
      'again_in': [42.0, 500000000.0],
    });
    expect((full as AskingFull).againIn, const Duration(milliseconds: 42500));
  });

  test('a reply short of a field is refused by its name', () {
    for (final field in ['token', 'ends', 'left_s', 'again_s']) {
      expect(
        () => Asked.fromData({...asked()}..remove(field)),
        throwsA(
          isA<PairingReplyError>().having(
            (e) => e.message,
            'message',
            contains('`$field`'),
          ),
        ),
      );
    }
    for (final again in [
      null,
      42,
      [42],
      [-1, 0],
      [1.5, 0],
    ]) {
      expect(
        () => Asking.fromData({'kind': 'full', 'again_in': again}),
        throwsA(isA<PairingReplyError>()),
      );
    }
    expect(() => Asked.fromData(null), throwsA(isA<PairingReplyError>()));
    expect(() => Polled.fromData([]), throwsA(isA<PairingReplyError>()));
    expect(
      () => Asked.fromData({...asked(), 'left_s': 'soon'}),
      throwsA(isA<PairingReplyError>()),
    );
  });
}
