/// Runs the kit's example server for a suite, which may be in a browser:
/// `crates/coqui-access-kit/examples/pairing_server.rs`, built beforehand.
/// `COQUI_PAIRING_SERVER` names a build elsewhere.
library;

import 'dart:convert';
import 'dart:io';

import 'package:stream_channel/stream_channel.dart';

Future<void> hybridMain(StreamChannel<Object?> channel, Object? options) async {
  final suffix = Platform.isWindows ? '.exe' : '';
  final binary = File(
    Platform.environment['COQUI_PAIRING_SERVER'] ??
        '../../../target/debug/examples/pairing_server$suffix',
  ).absolute;
  if (!binary.existsSync()) {
    channel.sink.add({
      'error':
          '${binary.path} is not there: cargo build -p coqui-access-kit '
          '--example pairing_server',
    });
    await channel.sink.close();
    return;
  }
  // It ends when its standard input closes, so it does not outlive this.
  final server = await Process.start(
    binary.path,
    (options! as List).cast<String>(),
  );
  server.stderr.drain<void>();
  channel.sink.add(
    jsonDecode(
      await server.stdout
          .transform(utf8.decoder)
          .transform(const LineSplitter())
          .first,
    ),
  );
  await channel.stream.first;
  await server.stdin.close();
  channel.sink.add(await server.exitCode);
  await channel.sink.close();
}
