/// Reads a file of cases the Rust tests write, on the VM and in a browser.
library;

import 'dart:convert';

import 'package:test/test.dart';

/// The decoded [file] of this package, for a suite in `test/`.
Future<Map<String, Object?>> readCases(String file) async {
  // Against the suite's own address, not this file's.
  final channel = spawnHybridUri('support/read_file.dart', message: file);
  final text = await channel.stream.first as String;
  return jsonDecode(text) as Map<String, Object?>;
}
