/// The package is plain Dart: nothing a television would have to build or
/// ship, and no client of its own.
@TestOn('vm')
library;

import 'dart:io';

import 'package:test/test.dart';

void main() {
  test('the library imports dart:async and itself alone', () {
    final sources = Directory('lib')
        .listSync(recursive: true)
        .whereType<File>()
        .where((f) => f.path.endsWith('.dart'))
        .toList();
    expect(sources, hasLength(greaterThan(5)));
    final directive = RegExp(
      r'''^\s*(?:import|export)\s+['"]([^'"]+)['"]''',
      multiLine: true,
    );
    for (final source in sources) {
      for (final match in directive.allMatches(source.readAsStringSync())) {
        final target = match[1]!;
        expect(
          target == 'dart:async' || !target.contains(':'),
          isTrue,
          reason: '${source.path} imports $target',
        );
      }
    }
  });

  test('it depends on no package and builds no native code', () {
    final pubspec = File('pubspec.yaml').readAsStringSync();
    expect(pubspec, isNot(matches(RegExp(r'^dependencies:', multiLine: true))));
    expect(Directory('hook').existsSync(), isFalse);
  });
}
