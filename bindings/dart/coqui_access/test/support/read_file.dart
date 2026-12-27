/// Reads a file of this package for a suite that runs in a browser.
library;

import 'dart:io';

import 'package:stream_channel/stream_channel.dart';

void hybridMain(StreamChannel<Object?> channel, Object? path) {
  channel.sink.add(File(path! as String).readAsStringSync());
  channel.sink.close();
}
