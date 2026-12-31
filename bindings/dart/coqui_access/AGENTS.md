# coqui_access (Dart) — API header

A client's side of signing in to a host, and of signing one device in from another (the device's
side and the approving person's): <https://github.com/Boriken-Dev/coqui-access/>. Self-contained: this file ships with the package.

A plain Dart package, Dart 3.10 or newer: no Flutter, no `dart:ffi`, no native library, no
dependency, no HTTP client. VM, Flutter, dart2js and dart2wasm. Two libraries, each on its own:

```dart
import 'package:coqui_access/sign_in.dart';   // against `coqui_access_signin::SignInReply`
import 'package:coqui_access/pairing.dart';   // against `coqui_access_kit::pairing`
```

## Signing in (`sign_in.dart`)

```dart
typedef SignInSend = Future<Object?> Function(SignInRequest request);
final class SignInRequest { const SignInRequest(String call, Map<String, Object?> body);
                            final String call; final Map<String, Object?> body; }  // toString: the call alone
abstract final class SignInCall { static const offer, password, code, recoveryCode, certificate,
                                  accessKey, account, proxy, passkeyChallenge, passkey, startAgain; }
// their text: offer, password, code, recovery_code, certificate, access_key, account, proxy,
// passkey_challenge, passkey, start_again

final class SignInClient {
  SignInClient({required SignInSend send});                      // one per person signing in
  Future<SignInReply> offer();
  Future<SignInReply> password(String? account, String password);  // body {name?, password}; null: the waiting sign-in's person
  Future<SignInReply> code(String code);                         // {code}
  Future<SignInReply> recoveryCode(String code);                 // {code}
  Future<SignInReply> certificate();                             // {}
  Future<SignInReply> accessKey(String key);                     // {key}
  Future<SignInReply> account(String account);                   // {name}
  Future<SignInReply> proxy();                                   // {}
  Future<SignInPasskeyReply> passkeyChallenge([String? account]);          // {name?}
  Future<SignInReply> passkey(String response, {String? handle});          // {response, handle?}
  Future<SignInReply> step(String call, [Map<String, Object?> body = const {}]);  // the app's own
  Future<void> startAgain();                                     // {}
}

sealed class SignInPasskeyReply {}
final class SignInChallenge extends SignInPasskeyReply { final String options; final String? handle;
                                                         factory SignInChallenge.fromData(Object? data); }
sealed class SignInReply extends SignInPasskeyReply { factory SignInReply.fromData(Object? data); }
final class SignInReplyDone    { final Map<Object?, Object?> reply; Object? get data; }
final class SignInReplyMore    { final List<String> methods; final bool next; final int? endsInS;
                                 final String? setup; final bool? certificate; }
final class SignInReplyRefused { final String reason; final bool ended; final int? againInS; }
final class SignInReplyError implements Exception { final String message; }
```

- **Sending.** The function sends `call` with `body` and answers the reply as decoded plain data. A refusal is
  a reply, **whatever status it comes with** (read the body of a 401 or 429). It **throws** when there is no
  reply, and the client throws that same object: not a refusal, and the token is kept. Give it a time limit.
- **The token.** A `more` that carries `token` puts it in the client's memory, and every later request has it
  as the body key `token` until: an answer is `done`; a `refused` with `ended` answers a request that sent that
  token; a `more` with `next` false and no token answers one; or `startAgain`, which drops it before sending
  (it stays dropped if the send throws) so that a late answer cannot bring it back. A host that keeps the
  waiting sign-in in a cookie sends no token and needs none back.
- After giving up a call that could sign the person in, wait for it to finish before sending `startAgain()`.
  Skip this for `offer()` and `passkeyChallenge()`, whose answers may be for an existing session.
- A `body` of the app's with a `token` key throws `ArgumentError`, and nothing is sent.
- **Unknown things pass**: a `reason`, a method id, a `setup` word and everything in `data` are handed through.
  A reply with no known `kind`, or a field of another type, throws `SignInReplyError`, never a success.
- `done`: `data` is the host's own as decoded, `null` when it sends none; `reply` is the very map received.
  A pairing's approval is another shape (`PairingSignedIn.reply`, the session beside `kind`).
- `passkeyChallenge`: a reply with a `kind` is a `SignInReply` (a refusal); any other is the challenge.
  `options` is WebAuthn's JSON text, whole.
- Seconds (`endsInS`, `againInS`) may arrive as `double`; a negative or a fraction is `SignInReplyError`.
- No `toString` or error of this package holds a password, code, key, token, challenge or the host's data.
  The bodies of the requests do hold them: keep them out of logs.
- The host: `coqui_access_signin::SignInReply` and `PasskeyChallenge`; that crate's example `sign_in_server`.

## Pairing (`pairing.dart`)

For a host built on `coqui_access_kit::pairing`. Two sides: the device that is to be signed in
(`Pairing`, first) and the signed-in person who lets it in (`PairingApprover`, under
[The approving side](#the-approving-side)).

### Sending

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

### The streams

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

### Time

`Asked.ends` is Unix seconds by the **server's** clock and is never compared with the device's,
which may be wrong. `until` is the device's clock at the reply plus `Asked.leftS`, for the
screen. The code is taken off a failing screen by elapsed time, not by the clock. A `waiting`
reply has its own `left_s` (`PolledWaiting.leftS`), for a caller that drives the requests.

```dart
abstract interface class PairingClock { DateTime now(); Duration elapsed(); Timer timer(Duration delay, void Function() run); }
final class SystemPairingClock implements PairingClock {}   // a test brings its own
```

### The approving side

```dart
enum PairingApproverCall { find, offer, request, approve, deny }
final class PairingApproverRequest { const PairingApproverRequest(PairingApproverCall call, Map<String, Object?> body);
                                     final PairingApproverCall call; final Map<String, Object?> body; }  // toString: the call alone
typedef PairingApproverSend = Future<Object?> Function(PairingApproverRequest request);

final class PairingApprover {
  const PairingApprover({required PairingApproverSend send, PairingClock clock = const SystemPairingClock(),
                         Duration every = const Duration(seconds: 3)});   // how often `request` is asked, at least 1 s
  Stream<PairingApproverState> find(String code);       // a device's code: typed, or `ScannedCode.code`
  Stream<PairingApproverState> offer();                // the person shows a QR code to a device
  Future<bool> approve(ShownRequest request);          // false: it was no longer possible
  Future<bool> deny(ShownRequest request);
}

sealed class PairingApproverState {}
final class PairingOfferShown     { final String offer; final DateTime until; }          // offer
final class PairingDeviceShown    { final ShownRequest request; final DateTime until; } // ask the person
final class PairingApproved       { final ShownRequest request; }                       // not fetched yet
final class PairingFetched        { final ShownRequest request; }                       // the device has it
final class PairingDeviceSignedIn { final ShownRequest request; }                       // the end
final class PairingRequestDenied  { final ShownRequest request; }                       // the end
final class PairingRequestEnded   {}                                                    // the end
final class PairingNotFound       {}                                                    // find, the end
final class PairingLookupRefused  { final Duration againIn; }                           // find, the end
final class PairingApproverFailed { final Object error; final Duration retryIn; final PairingApproverState? shown; }
```

- `body`: `find` `{code}`, `offer` `{}`, `request` `{id}`, `approve` and `deny` `ShownRequest.data`
  (the request as the host answered it: the host reads it as `Request`).
- The function answers the route's reply as decoded plain data and **throws** when the request
  failed, **also for a person who is not signed in**: that object is handed on. Give it a time limit.
- A route's reply is the kit's value: `find` → `Lookup`, `offer` → `Offered`, `request` →
  `Request` or `null`, `approve` and `deny` → `true` or `false`.
- **The code** goes to the host as typed. The host's `find` ignores case, spaces and dashes and
  reads I and L as 1 and O as 0; `request.code` is the code as the device shows it.
- **Streams** are single-subscription; nothing is sent before `listen`. Each `find` or `offer` is its
  own request, followed by `request` every `every`. A reply that says nothing new emits nothing,
  except to put the state back after failures (the same object).
- `find`: `PairingNotFound` (wrong or ended code) and `PairingLookupRefused` (too many wrong codes;
  look again after `againIn`) end the stream. Else the request is shown as its state says.
- `offer`: `PairingOfferShown`, then `PairingDeviceShown` once a device has taken it. An offer that
  ends is **not** followed by another: call `offer()` again when the person asks.
- **Before approving** show `request.device`, `request.address`, and `request.code` (a device that
  asked) or `request.compare` (an offer), and ask whether the device shows the same. Pass the
  `request` of the state that was on the screen: the host refuses it for any other device.
- `approve` and `deny` send once, and throw what the sender threw or a `PairingReplyError`. After a
  lost reply the stream still says where the request got to.
- **It stops asking** at `PairingDeviceSignedIn`, `PairingRequestDenied` or `PairingRequestEnded`,
  when the subscription is cancelled, and at the request's end, where it asks one last time.
  `PairingRequestEnded`: the request's time is over, or it is gone, before the device was seen to
  fetch an approval. At the end a request last seen as `PairingFetched` closes the stream with no
  further state (the host never said the device signed in).
- A failed or unreadable reply is `PairingApproverFailed`, sent again after `retryIn`: from 1 s for
  `find` and `offer`, from `every` for `request`, doubling to at most 60 s, and never past the
  request's end. `shown` is the state still on the screen.
- `cancel()` of the subscription stops every timer and sends nothing: a request that waits stays on
  the host until it ends. Pausing does not stop the asking.

### Codes and links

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
- **Signing in first**: read the link before anything navigates, keep the `ScannedPairing`, sign
  the person in, then go on (`find(scanned.code)`). Keep it in memory, or, where signing in leaves
  the page, in storage of that tab; never in a query string or a log.
- `readPairingLink` takes the last `code=` or `offer=` of the fragment, and that name alone
  says which it is. A value over 256 characters is `null`.

### Value classes

The kit's shapes, for a caller that drives the requests itself. `fromData` reads plain data
and throws `PairingReplyError` (`Exception`, `message` names the field, never a value).

```dart
final class Asked  { token; String? code; String? compare; int ends; int leftS; int againS;
                     factory Asked.fromData(Object? data, [String what = 'ask']); }
sealed class Asking { factory Asking.fromData(Object? data); }   // AskingAsked(Asked asked) | AskingFull(Duration againIn)
sealed class Polled { factory Polled.fromData(Object? data); }   // PolledWaiting(ends, againS, leftS) | PolledApproved(reply) | PolledDenied | PolledGone

final class Offered      { String id; String offer; int ends; int leftS; factory Offered.fromData(Object? data); }
enum RequestState        { waiting, approved, fetched, signedIn, denied, ended }     // `State`
final class ShownRequest { String id; String device; String? address; String? code; String? compare;    // `Request`
                           int made; int ends; int leftS; RequestState state;
                           Map<String, Object?> get data;                             // what `approve` sends back
                           factory ShownRequest.fromData(Object? data, [String what = 'request']); }
sealed class Lookup { factory Lookup.fromData(Object? data); }   // LookupFound(request) | LookupNotFound | LookupRefused(clearsIn)
```

- `again_in` and `clears_in` are `[seconds, nanoseconds]`; an absent `code`, `compare` or
  `address` is left out. `device` is empty until an offer is taken. A whole
  number may arrive as a `double` (a browser's own JSON reader).

### Secrets

No `toString` shows a token, an offer, a code, a device's name or address, or a reply; no error of
this package quotes one. `PairingFailed.error` and `PairingApproverFailed.error` are the sender's own
object: do not put a token in it.
