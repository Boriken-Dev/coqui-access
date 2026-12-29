/// Runs the sign-in example server for a suite:
/// `crates/coqui-access-signin/examples/sign_in_server.rs`, built beforehand.
/// `COQUI_SIGN_IN_SERVER` names a build elsewhere.
library;

import 'package:stream_channel/stream_channel.dart';

import 'server.dart' show runExample;

Future<void> hybridMain(StreamChannel<Object?> channel, Object? options) =>
    runExample(
      channel,
      options,
      package: 'coqui-access-signin',
      example: 'sign_in_server',
      variable: 'COQUI_SIGN_IN_SERVER',
    );
