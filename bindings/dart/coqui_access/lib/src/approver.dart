// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

import 'answers.dart';
import 'approver_states.dart';
import 'clock.dart';
import 'request.dart';
import 'run.dart';

/// The signed-in person's side of pairing, over the application's own
/// [PairingApproverSend].
///
/// [find] and [offer] answer a single-subscription stream that sends nothing
/// until it is listened to, and that asks `request` every [every] until the
/// request is over. Cancelling the subscription stops every timer and sends
/// nothing: a request that waits stays on the host until it ends. Pausing does
/// not stop the asking.
final class PairingApprover {
  /// Sends through [send]; [clock] is for a test.
  const PairingApprover({
    required this.send,
    this.clock = const SystemPairingClock(),
    this.every = const Duration(seconds: 3),
  });

  /// Sends one request.
  final PairingApproverSend send;

  /// The time the streams run by.
  final PairingClock clock;

  /// How often the streams ask `request`, at least a second.
  final Duration every;

  /// Looks up the request behind [code], a device's code as the person typed it
  /// or as `ScannedCode.code` has it. The host ignores case, spaces and dashes.
  ///
  /// [PairingNotFound] or [PairingLookupRefused] end the stream. Else
  /// [PairingDeviceShown], then what became of the request, and
  /// [PairingApproverFailed] while requests fail.
  Stream<PairingApproverState> find(String code) {
    final run = _Run(send, clock, every);
    return run.stream(() => run.find(code));
  }

  /// Offers to sign a device in as the person: [PairingOfferShown] to show as a
  /// QR code, [PairingDeviceShown] once a device took it, then what became of
  /// the request. An offer that ended is not made again.
  Stream<PairingApproverState> offer() {
    final run = _Run(send, clock, every);
    return run.stream(run.offer);
  }

  /// Signs the device of [request] in as the person: pass the request of the
  /// state the person was shown, which the host refuses for any other device.
  /// `false` when it was no longer possible. Sent once: it throws what [send]
  /// threw, or a [PairingReplyError].
  Future<bool> approve(ShownRequest request) =>
      _answer(PairingApproverCall.approve, request);

  /// Refuses [request], also taking back an approval the device has not
  /// fetched. As [approve] otherwise.
  Future<bool> deny(ShownRequest request) =>
      _answer(PairingApproverCall.deny, request);

  Future<bool> _answer(PairingApproverCall call, ShownRequest request) async {
    final done = await send(PairingApproverRequest(call, request.data));
    if (done is bool) return done;
    throw PairingReplyError('the ${call.name} reply is not true or false');
  }
}

/// An answer that arrived, which may itself be `null`; whether it took more
/// than one try, and whether it was asked at or past the request's end.
typedef _Answer<T> = ({T value, bool retried, bool atEnd});

/// One listened stream.
final class _Run extends PairingRun<PairingApproverState> {
  _Run(this.send, super.clock, this.every);

  final PairingApproverSend send;
  final Duration every;

  /// The state on the screen.
  PairingApproverState? _shown;

  /// When the request ends on [PairingClock.elapsed] and on the page's clock;
  /// `null` before the host named a request.
  Duration? _deadline;
  DateTime? _until;

  Future<void> find(String code) async {
    final answer = await _ask(
      PairingApproverCall.find,
      {'code': code},
      _readLookup,
      firstRetry,
    );
    if (answer == null || stopped) return;
    switch (answer.value) {
      case LookupNotFound():
        emit(const PairingNotFound());
      case LookupRefused(:final clearsIn):
        emit(PairingLookupRefused(clearsIn));
      case LookupFound(:final request):
        _hold(request.leftS);
        if (!_see(request)) await _follow(request.id);
    }
  }

  Future<void> offer() async {
    final answer = await _ask(
      PairingApproverCall.offer,
      {},
      Offered.fromData,
      firstRetry,
    );
    if (answer == null || stopped) return;
    final offered = answer.value;
    _hold(offered.leftS);
    _show(PairingOfferShown(offered.offer, _until!));
    await _follow(offered.id);
  }

  static Lookup _readLookup(Object? data) {
    final lookup = Lookup.fromData(data);
    if (lookup is LookupFound && lookup.request.code == null) {
      throw PairingReplyError('the find reply has no text `code`');
    }
    return lookup;
  }

  // `null` is an answer of its own: the request is not there for this person.
  ShownRequest? _readRequest(Object? data) {
    if (data == null) return null;
    final request = ShownRequest.fromData(data);
    // A device that took an offer is approved by its comparison code.
    if (_shown is PairingOfferShown &&
        request.device.isNotEmpty &&
        request.compare == null) {
      throw PairingReplyError('the request reply has no text `compare`');
    }
    return request;
  }

  void _hold(int leftS) {
    final left = Duration(seconds: leftS < 0 ? 0 : leftS);
    _deadline = clock.elapsed() + left;
    _until = clock.now().add(left);
  }

  /// How long the request still lasts, `null` before there is one. The host's
  /// `ends` is never compared with the page's clock.
  Duration? get _left {
    final deadline = _deadline;
    if (deadline == null) return null;
    final left = deadline - clock.elapsed();
    return left.isNegative ? Duration.zero : left;
  }

  void _show(PairingApproverState state) {
    _shown = state;
    emit(state);
  }

  /// Says what [request] says when that is news. `true` when it is over.
  bool _see(ShownRequest request) {
    final state = switch (request.state) {
      RequestState.waiting =>
        request.device.isEmpty ? null : PairingDeviceShown(request, _until!),
      RequestState.approved => PairingApproved(request),
      RequestState.fetched => PairingFetched(request),
      RequestState.signedIn => PairingDeviceSignedIn(request),
      RequestState.denied => PairingRequestDenied(request),
      RequestState.ended => const PairingRequestEnded(),
    };
    if (state != null && state.runtimeType != _shown.runtimeType) _show(state);
    return state is PairingDeviceSignedIn ||
        state is PairingRequestDenied ||
        state is PairingRequestEnded;
  }

  /// Asks `request` until it is over, the last time at its end.
  Future<void> _follow(String id) async {
    final between = every < firstRetry ? firstRetry : every;
    while (true) {
      final left = _left!;
      if (!await pause(left < between ? left : between)) return;
      final answer = await _ask(
        PairingApproverCall.request,
        {'id': id},
        _readRequest,
        between,
      );
      if (stopped) return;
      final request = answer?.value;
      if (request == null) break;
      final before = _shown;
      if (_see(request)) return;
      if (answer!.atEnd) break;
      // The state goes back on the screen after a failure.
      if (answer.retried && before != null && identical(before, _shown)) {
        emit(before);
      }
    }
    // A device that fetched did so before the end, whether or not the host
    // says it signed in.
    if (_shown is! PairingFetched) emit(const PairingRequestEnded());
  }

  /// Sends until a reply [read] takes arrives, telling each failure and waiting
  /// longer each time, never past the request's end. `null` when the stream
  /// stopped, or when the request's end passed without a reply.
  Future<_Answer<T>?> _ask<T>(
    PairingApproverCall call,
    Map<String, Object?> body,
    T Function(Object? data) read,
    Duration first,
  ) async {
    var wait = first > longestRetry ? longestRetry : first;
    var retried = false;
    while (true) {
      final atEnd = _left == Duration.zero;
      try {
        final value = read(await send(PairingApproverRequest(call, body)));
        return (value: value, retried: retried, atEnd: atEnd);
      } catch (error) {
        if (stopped || atEnd) return null;
        final left = _left;
        final retryIn = left != null && left < wait ? left : wait;
        emit(
          PairingApproverFailed(
            error,
            retryIn,
            left == Duration.zero ? null : _shown,
          ),
        );
        retried = true;
        if (!await pause(retryIn)) return null;
        wait *= 2;
        if (wait > longestRetry) wait = longestRetry;
      }
    }
  }
}
