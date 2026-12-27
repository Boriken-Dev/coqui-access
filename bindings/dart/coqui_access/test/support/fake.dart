/// A host and a clock a test moves by hand: nothing here waits in real time.
library;

import 'dart:async';

import 'package:coqui_access/pairing.dart';
import 'package:test/test.dart';

const token = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.tokentokentoken';
const offer = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.offerofferoffer';

/// A clock years behind the host's, so a time taken from the host would show.
final class FakeClock implements PairingClock {
  final DateTime start = DateTime.utc(2001, 3, 1);
  var _elapsed = Duration.zero;
  final _timers = <_FakeTimer>[];

  @override
  DateTime now() => start.add(_elapsed);

  @override
  Duration elapsed() => _elapsed;

  @override
  Timer timer(Duration delay, void Function() run) {
    final timer = _FakeTimer(_elapsed + delay, run);
    _timers.add(timer);
    return timer;
  }

  /// How many timers are still to run.
  int get pending => _timers.where((t) => t.isActive).length;

  /// Moves time on by [time], running each timer at its own moment.
  Future<void> advance(Duration time) async {
    final target = _elapsed + time;
    await _settle();
    while (true) {
      _timers.removeWhere((t) => !t.isActive);
      final due = _timers.where((t) => t.at <= target).toList()
        ..sort((a, b) => a.at.compareTo(b.at));
      if (due.isEmpty) break;
      final next = due.first;
      _elapsed = next.at;
      next.fire();
      await _settle();
    }
    _elapsed = target;
    await _settle();
  }

  // One turn of the event loop runs every microtask waiting before it.
  static Future<void> _settle() => pumpEventQueue(times: 2);

  Future<void> seconds(num count) =>
      advance(Duration(milliseconds: (count * 1000).round()));
}

final class _FakeTimer implements Timer {
  _FakeTimer(this.at, this._run);

  final Duration at;
  final void Function() _run;
  var _active = true;

  void fire() {
    _active = false;
    _run();
  }

  @override
  void cancel() => _active = false;

  @override
  bool get isActive => _active;

  @override
  int get tick => 0;
}

/// Answers what [respond] says, and keeps what was asked and when.
final class FakeHost {
  FakeHost(this.clock);

  final FakeClock clock;
  final requests = <PairingRequest>[];
  final times = <Duration>[];
  FutureOr<Object?> Function(PairingRequest request) respond = (_) =>
      throw StateError('no answer scripted');

  Future<Object?> send(PairingRequest request) async {
    requests.add(request);
    times.add(clock.elapsed());
    return respond(request);
  }

  int count(PairingCall call) => requests.where((r) => r.call == call).length;

  /// The moments, in seconds, at which [call] was sent.
  List<int> at(PairingCall call) => [
    for (var i = 0; i < requests.length; i++)
      if (requests[i].call == call) times[i].inSeconds,
  ];

  /// An ordinary host: `ask` and `take` as given, `poll` waiting.
  void answer({
    Object? Function()? ask,
    Object? Function()? take,
    Object? Function()? poll,
  }) {
    respond = (request) => switch (request.call) {
      PairingCall.ask => (ask ?? () => asked())(),
      PairingCall.take => (take ?? () => taken())(),
      PairingCall.poll => (poll ?? () => waiting())(),
      PairingCall.cancel => true,
    };
  }
}

Map<String, Object?> asked({
  String code = 'ABC123',
  String withToken = token,
  int againS = 3,
  int? leftS = 300,
}) => {
  'kind': 'asked',
  'token': withToken,
  'code': code,
  'ends': 1700000300,
  'again_s': againS,
  'left_s': ?leftS,
};

Map<String, Object?> taken({int? leftS = 300}) => {
  'token': token,
  'compare': 'M4T7',
  'ends': 1700000300,
  'again_s': 3,
  'left_s': ?leftS,
};

Map<String, Object?> full([int seconds = 42]) => {
  'kind': 'full',
  'again_in': [seconds, 0],
};

Map<String, Object?> waiting([int againS = 3]) => {
  'kind': 'waiting',
  'ends': 1700000300,
  'again_s': againS,
};

Map<String, Object?> approved() => {
  'kind': 'approved',
  'session': 'the-session-secret',
  'person': {'name': 'ana'},
};

Map<String, Object?> denied() => {'kind': 'denied'};

Map<String, Object?> gone() => {'kind': 'gone'};

/// A listened stream and what it said so far.
final class Watched {
  Watched(Stream<PairingState> stream) {
    subscription = stream.listen(states.add, onDone: () => done = true);
  }

  late final StreamSubscription<PairingState> subscription;
  final states = <PairingState>[];
  var done = false;

  PairingState get last => states.last;
}
