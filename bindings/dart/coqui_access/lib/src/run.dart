// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// What the streams of both sides share. Not exported.

import 'dart:async';

import 'clock.dart';

/// The longest wait before a failed request is sent again.
const longestRetry = Duration(minutes: 1);

/// The first wait before a request that starts a stream is sent again.
const firstRetry = Duration(seconds: 1);

/// One listened stream of states [S], and the waits in it.
abstract base class PairingRun<S> {
  PairingRun(this.clock);

  /// The time the stream runs by.
  final PairingClock clock;

  late final StreamController<S> _out;

  /// Whether the subscription is over.
  var stopped = false;

  Timer? _sleep;
  Completer<bool>? _woken;

  /// The stream [flow] emits into, started by listening to it.
  Stream<S> stream(Future<void> Function() flow) {
    _out = StreamController<S>(
      onListen: () async {
        await flow();
        finished();
        if (!stopped) await _out.close();
      },
      onCancel: stop,
    );
    return _out.stream;
  }

  /// The flow is over.
  void finished() {}

  /// Says [state], unless the subscription is over.
  void emit(S state) {
    if (!stopped) _out.add(state);
  }

  /// Waits [time]. `false` when the stream stopped.
  Future<bool> pause(Duration time) {
    if (stopped) return Future.value(false);
    final woken = _woken = Completer<bool>();
    _sleep = clock.timer(time, () => woken.complete(true));
    return woken.future;
  }

  /// Ends every wait. Safe to call again.
  void stop() {
    stopped = true;
    _sleep?.cancel();
    final woken = _woken;
    if (woken != null && !woken.isCompleted) woken.complete(false);
  }
}
