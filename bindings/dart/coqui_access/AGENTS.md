# coqui_access (Dart) — API header

The device's side of signing one device in from another, for a host built on
`coqui_access_kit::pairing`: <https://github.com/Boriken-Dev/coqui-access/>. Self-contained:
this file ships with the package.

A plain Dart package, Dart 3.10 or newer: no Flutter, no `dart:ffi`, no native library, no
dependency, no HTTP client. VM, Flutter, dart2js and dart2wasm. One library:

```dart
import 'package:coqui_access/pairing.dart';
```

## Sending

```dart
enum PairingCall { ask, take, poll, cancel }
final class PairingRequest { const PairingRequest(PairingCall call, Map<String, Object?> body);
                             final PairingCall call; final Map<String, Object?> body; }
typedef PairingSend = Future<Object?> Function(PairingRequest request);
```

- `body`: `ask` `{name}`, `take` `{offer, name}`, `poll` and `cancel` `{token}`.
- The function answers the route's reply as decoded plain data and **throws** when the request
  failed (network, status, decoding). **Give it a time limit**: a request that never answers
  stops the stream where it is.
- A route's reply is the kit's value: `ask` → `Asking`, `take` → `Asked` or `null`, `poll` →
  `Polled`, with one thing the **host** does: it replaces `Approved` with a map of
  `kind: "approved"` and its own session. `cancel`'s reply is not read.

## The streams

```dart
final class Pairing {
  const Pairing({required PairingSend send, PairingClock clock = const SystemPairingClock()});
  Stream<PairingState> ask(String name);                 // a television
  Stream<PairingState> take(String offer, String name);  // a telephone
}

sealed class PairingState {}
final class PairingCodeShown    { final String code; final DateTime until; }         // ask
final class PairingCompareShown { final String compare; final DateTime until; }      // take
final class PairingFull         { final Duration againIn; }                          // ask
final class PairingSignedIn     { final Map<Object?, Object?> reply; }               // the end
final class PairingDenied       {}                                                   // the end
final class PairingFailed       { final Object error; final Duration retryIn; final PairingState? shown; }
final class PairingOfferNotTaken {}                                                  // take, the end
final class PairingEnded        {}                                                   // take, the end
```

- Single-subscription streams; nothing is sent before `listen`. Each call of `ask` or `take`
  is its own request.
- `poll` every `again_s` of the last reply (at least 1 s). A `waiting` reply emits nothing,
  except to put the code back after failures (the same state object).
- `ask`: `gone` asks again at once and shows the new code. `full` emits `PairingFull` and asks
  again after `againIn` (at least 1 s). `denied` ends the stream and nothing is asked again.
- `take`: never asks again. `null` from `take` is `PairingOfferNotTaken` (ended, or somebody
  else took it: tell the person to refuse it on the page; also what a retry answers when the
  first reply was lost). `gone` after it was taken is `PairingEnded`.
- A failed or unreadable reply is `PairingFailed`, sent again after `retryIn`: from 1 s for
  `ask` and `take`, from `again_s` for `poll`, doubling to at most 60 s. It never gives up by
  itself; cancel when it should. `shown` is the code state still on the screen, `null` once
  its `leftS` ran out; that moment emits a `PairingFailed` of its own.
- `cancel()` of the subscription stops every timer and sends `cancel` once for a request that
  waits, also for one whose reply arrives afterwards. It does not wait for that request and
  ignores its failure. After the end it sends nothing. Pausing does not stop polling.
- `PairingSignedIn.reply` is the very map the sender answered.

## Time

`Asked.ends` is Unix seconds by the **server's** clock and is never compared with the device's,
which may be wrong. `until` is the device's clock at the reply plus `Asked.leftS`, for the
screen. The code is taken off a failing screen by elapsed time, not by the clock.

```dart
abstract interface class PairingClock { DateTime now(); Duration elapsed(); Timer timer(Duration delay, void Function() run); }
final class SystemPairingClock implements PairingClock {}   // a test brings its own
```

## Codes and links

```dart
String formatPairingCode(String code);              // groups of at most 4: ABC-123, ABCD-1234, M4T7
String pairingLink(String page, String code);       // as coqui_access_kit::pairing::link
String pairingOfferLink(String page, String offer); // as coqui_access_kit::pairing::offer_link
ScannedPairing? readPairingLink(String link);       // null: no code or offer in the fragment
sealed class ScannedPairing {}
final class ScannedCode  { final String code; }     // a device's code: a person approves it
final class ScannedOffer { final String offer; }    // for Pairing.take
```

- `pairingLink` puts `code=` and `pairingOfferLink` puts `offer=` in the fragment, keeping a
  fragment `page` has (`#/pair?code=ABC123`).
- **An offer's link is a secret until the offer ends**: keep it out of logs.
- `readPairingLink` takes the last `code=` or `offer=` of the fragment, and that name alone
  says which it is. A value over 256 characters is `null`.

## Value classes

The kit's shapes, for a caller that drives the requests itself. `fromData` reads plain data
and throws `PairingReplyError` (`Exception`, `message` names the field, never a value).

```dart
final class Asked  { token; String? code; String? compare; int ends; int leftS; int againS;
                     factory Asked.fromData(Object? data, [String what = 'ask']); }
sealed class Asking { factory Asking.fromData(Object? data); }   // AskingAsked(Asked asked) | AskingFull(Duration againIn)
sealed class Polled { factory Polled.fromData(Object? data); }   // PolledWaiting(ends, againS) | PolledApproved(reply) | PolledDenied | PolledGone
```

- `again_in` is `[seconds, nanoseconds]`; an absent `code` or `compare` is left out. A whole
  number may arrive as a `double` (a browser's own JSON reader).

## Secrets

No `toString` shows a token, an offer, a code or a reply; no error of this package quotes one.
`PairingFailed.error` is the sender's own object: do not put a token in it.
