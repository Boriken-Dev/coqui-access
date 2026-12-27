// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import 'dart:async';

/// The time a pairing stream runs by. A test brings its own.
abstract interface class PairingClock {
  /// The device's clock, which may be wrong by years: only for a time shown on
  /// the device's own screen.
  DateTime now();

  /// Time passed since some fixed moment, which no change of the clock moves.
  Duration elapsed();

  /// A timer that runs [run] after [delay].
  Timer timer(Duration delay, void Function() run);
}

/// The system's clock and timers.
final class SystemPairingClock implements PairingClock {
  /// The system's clock and timers.
  const SystemPairingClock();

  static final _watch = Stopwatch()..start();

  @override
  DateTime now() => DateTime.now();

  @override
  Duration elapsed() => _watch.elapsed;

  @override
  Timer timer(Duration delay, void Function() run) => Timer(delay, run);
}
