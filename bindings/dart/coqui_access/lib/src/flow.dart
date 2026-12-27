// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import 'dart:async';

import 'answers.dart';
import 'clock.dart';
import 'request.dart';
import 'states.dart';

/// The longest wait before a failed request is sent again.
const _longestRetry = Duration(minutes: 1);

/// The first wait before `ask` or `take` is sent again; a failed `poll` first
/// waits what the host said to.
const _firstRetry = Duration(seconds: 1);

const _second = Duration(seconds: 1);

/// The device's side of pairing, over the application's own [PairingSend].
///
/// Each method answers a single-subscription stream that sends nothing until it
/// is listened to. Cancelling the subscription stops every timer and sends
/// `cancel` once for a request that waits; a request whose reply is still on
/// its way is cancelled when it arrives. Cancelling does not wait for that
/// request, and its failure is ignored. Pausing does not stop the polling.
final class Pairing {
  /// Sends through [send]; [clock] is for a test.
  const Pairing({required this.send, this.clock = const SystemPairingClock()});

  /// Sends one request.
  final PairingSend send;

  /// The time the streams run by.
  final PairingClock clock;

  /// Asks to be signed in, as the television does: [name] is what the approving
  /// page shows for the device.
  ///
  /// [PairingCodeShown] while somebody may approve it, [PairingFull] while the
  /// host holds too many requests, [PairingFailed] while requests fail, and at
  /// the end [PairingSignedIn] or [PairingDenied]. A request that ends without
  /// an answer is asked again, shown by a new code. It never ends by itself
  /// otherwise.
  Stream<PairingState> ask(String name) =>
      _Run(send, clock).stream((run) => run.ask(name));

  /// Takes [offer], read from a QR code, as the telephone does; [name] is what
  /// the approving page shows for the device.
  ///
  /// [PairingCompareShown] while the person may approve it, [PairingFailed]
  /// while requests fail, and at the end [PairingSignedIn], [PairingDenied],
  /// [PairingOfferNotTaken] or [PairingEnded]. Nothing is asked again.
  Stream<PairingState> take(String offer, String name) =>
      _Run(send, clock).stream((run) => run.take(offer, name));
}

/// An answer that arrived, which may itself be `null`, and whether it took more
/// than one try.
typedef _Answer<T> = ({T value, bool retried});

/// One listened stream.
final class _Run {
  _Run(this.send, this.clock);

  final PairingSend send;
  final PairingClock clock;

  late final StreamController<PairingState> _out;
  var _stopped = false;

  /// The token of the request that waits: what `cancel` gives up.
  String? _token;

  /// The code on the screen, and when it ends on [PairingClock.elapsed].
  PairingState? _shown;
  Duration? _deadline;
  Timer? _expiry;

  /// The failure the stream is in, and when its request is sent again.
  PairingFailed? _failed;
  Duration _retryAt = Duration.zero;

  Timer? _sleep;
  Completer<bool>? _woken;

  Stream<PairingState> stream(Future<void> Function(_Run run) flow) {
    _out = StreamController<PairingState>(
      onListen: () async {
        await flow(this);
        _expiry?.cancel();
        if (!_stopped) await _out.close();
      },
      onCancel: _stop,
    );
    return _out.stream;
  }

  Future<void> ask(String name) async {
    while (!_stopped) {
      final answer = await _request(
        PairingRequest(PairingCall.ask, {'name': name}),
        _readAsking,
        _firstRetry,
      );
      if (answer == null) return;
      switch (answer.value) {
        case AskingFull(:final againIn):
          if (_stopped) return;
          final wait = againIn < _second ? _second : againIn;
          _emit(PairingFull(wait));
          if (!await _pause(wait)) return;
        case AskingAsked(:final asked):
          if (!_hold(asked)) return;
          _show(PairingCodeShown(asked.code!, _until(asked)));
          if (await _wait(asked) is! PolledGone) return;
          _forget();
      }
    }
  }

  Future<void> take(String offer, String name) async {
    final answer = await _request(
      PairingRequest(PairingCall.take, {'offer': offer, 'name': name}),
      _readTaken,
      _firstRetry,
    );
    if (answer == null) return;
    final asked = answer.value;
    if (asked == null) {
      if (!_stopped) _emit(const PairingOfferNotTaken());
      return;
    }
    if (!_hold(asked)) return;
    _show(PairingCompareShown(asked.compare!, _until(asked)));
    if (await _wait(asked) is PolledGone) _emit(const PairingEnded());
  }

  static Asking _readAsking(Object? data) {
    final asking = Asking.fromData(data);
    if (asking is AskingAsked && asking.asked.code == null) {
      throw PairingReplyError('the ask reply has no text `code`');
    }
    return asking;
  }

  // `null` is an answer of its own: the offer was not there to take.
  static Asked? _readTaken(Object? data) {
    if (data == null) return null;
    final asked = Asked.fromData(data, 'take');
    if (asked.compare == null) {
      throw PairingReplyError('the take reply has no text `compare`');
    }
    return asked;
  }

  /// Takes on the request [asked]; gives it up, and answers `false`, when the
  /// stream stopped while it was on its way.
  bool _hold(Asked asked) {
    if (_stopped) {
      _giveUp(asked.token);
      return false;
    }
    _token = asked.token;
    return true;
  }

  /// When the code of [asked] ends on the device's clock, also arming the
  /// timer that takes it off the screen. `ends` is never compared with the
  /// device's clock.
  DateTime? _until(Asked asked) {
    final leftS = asked.leftS;
    if (leftS == null) return null;
    final left = Duration(seconds: leftS < 0 ? 0 : leftS);
    _deadline = clock.elapsed() + left;
    _expiry = clock.timer(left, _expired);
    return clock.now().add(left);
  }

  void _show(PairingState state) {
    _shown = state;
    _emit(state);
  }

  /// The code on the screen, while it lasts.
  PairingState? get _lasting {
    final deadline = _deadline;
    return deadline != null && clock.elapsed() >= deadline ? null : _shown;
  }

  /// The code's time ran out: a failure that was showing it shows it no more.
  void _expired() {
    final failed = _failed;
    if (failed == null || failed.shown == null) return;
    final left = _retryAt - clock.elapsed();
    final over = _failed = PairingFailed(
      failed.error,
      left.isNegative ? Duration.zero : left,
      null,
    );
    _emit(over);
  }

  void _forget() {
    _expiry?.cancel();
    _expiry = null;
    _deadline = null;
    _shown = null;
  }

  /// Polls until the request is answered. `null` when the stream stopped.
  Future<Polled?> _wait(Asked asked) async {
    var every = _interval(asked.againS);
    while (true) {
      if (!await _pause(every)) return null;
      final answer = await _request(
        PairingRequest(PairingCall.poll, {'token': asked.token}),
        Polled.fromData,
        every,
      );
      if (answer == null || _stopped) return null;
      final polled = answer.value;
      switch (polled) {
        case PolledWaiting(:final againS):
          every = _interval(againS);
          // The code goes back on the screen after a failure.
          final shown = _shown;
          if (answer.retried && shown != null) _emit(shown);
        case PolledApproved(:final reply):
          _token = null;
          _emit(PairingSignedIn(reply));
          return polled;
        case PolledDenied():
          _token = null;
          _emit(const PairingDenied());
          return polled;
        case PolledGone():
          _token = null;
          return polled;
      }
    }
  }

  static Duration _interval(int againS) =>
      Duration(seconds: againS < 1 ? 1 : againS);

  /// Sends [request] until a reply [read] takes arrives, telling each failure
  /// and waiting longer each time. `null` when the stream stopped first.
  Future<_Answer<T>?> _request<T>(
    PairingRequest request,
    T Function(Object? data) read,
    Duration first,
  ) async {
    var wait = first > _longestRetry ? _longestRetry : first;
    var retried = false;
    while (true) {
      try {
        final value = read(await send(request));
        _failed = null;
        return (value: value, retried: retried);
      } catch (error) {
        if (_stopped) return null;
        _retryAt = clock.elapsed() + wait;
        final failed = _failed = PairingFailed(error, wait, _lasting);
        _emit(failed);
        retried = true;
        if (!await _pause(wait)) return null;
        wait *= 2;
        if (wait > _longestRetry) wait = _longestRetry;
      }
    }
  }

  void _emit(PairingState state) {
    if (!_stopped) _out.add(state);
  }

  /// Waits [time]. `false` when the stream stopped.
  Future<bool> _pause(Duration time) {
    if (_stopped) return Future.value(false);
    final woken = _woken = Completer<bool>();
    _sleep = clock.timer(time, () => woken.complete(true));
    return woken.future;
  }

  void _stop() {
    if (_stopped) return;
    _stopped = true;
    _expiry?.cancel();
    _sleep?.cancel();
    final woken = _woken;
    if (woken != null && !woken.isCompleted) woken.complete(false);
    final token = _token;
    _token = null;
    if (token != null) _giveUp(token);
  }

  /// Tells the host once; a failure to do so is nobody's to hear.
  void _giveUp(String token) {
    Future.sync(
      () => send(PairingRequest(PairingCall.cancel, {'token': token})),
    ).then<void>((_) {}, onError: (Object _) {});
  }
}
