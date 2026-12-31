# coqui_access (Dart)

A client's side of signing in to a host built on
[`coqui_access`](https://github.com/Boriken-Dev/coqui-access):

- **Signing in** (`package:coqui_access/sign_in.dart`): a password, a one-time code, a passkey and the rest,
  one step after another, against a host that answers as `coqui_access_signin::SignInReply`.
- **Signing one device in from another** (`package:coqui_access/pairing.dart`), against a host built on
  `coqui_access_kit::pairing`: the device that is to be signed in, and the signed-in person who lets it in.

Plain Dart: no Flutter, no `dart:ffi`, no native library, no dependency. It runs on Android
(32-bit ARM included), iOS, desktop and the web (JavaScript and WebAssembly). Your application
sends the requests, so the address, the HTTP client, cookies and the format stay yours.

## Signing in

One function takes a request and answers the host's reply as plain data. A refusal is a reply too, whatever
status it comes with; the function throws only when there is none. Here with `package:http` and JSON:

```dart
import 'dart:convert';

import 'package:coqui_access/sign_in.dart';
import 'package:http/http.dart' as http;

final web = http.Client();
final host = Uri.parse('https://host.example/');

Future<Object?> send(SignInRequest request) async {
  final reply = await web
      .post(
        host.resolve('sign-in/${request.call}'),
        headers: {'content-type': 'application/json'},
        body: jsonEncode(request.body),
      )
      // Nothing else ends a request that never answers.
      .timeout(const Duration(seconds: 15));
  if (!const {200, 401, 429}.contains(reply.statusCode)) {
    throw Exception('${request.call}: status ${reply.statusCode}');
  }
  return jsonDecode(utf8.decode(reply.bodyBytes));
}

final signIn = SignInClient(send: send);
```

Every call answers a `SignInReply`, and a screen needs no more than its three kinds:

```dart
void show(Screen screen, SignInReply reply) {
  switch (reply) {
    case SignInReplyDone(:final data):
      screen.signedIn(data);
    case SignInReplyMore(:final methods, :final next):
      screen.ask(methods, secondStep: next);
    case SignInReplyRefused(:final reason, :final ended, :final againInS):
      screen.refused(reason, startOver: ended, waitSeconds: againInS);
  }
}

Future<void> run(Screen screen) async {
  show(screen, await signIn.offer());
  show(screen, await signIn.password(screen.name, screen.password));
  show(screen, await signIn.code(screen.code));
}
```

`Screen` stands for your user interface. The method ids are the host's (`password`, `totp`, `passkey` and so
on); show the ones you know.

- A **request that fails** throws what your function threw. It is not a refusal, and the sign-in still waits:
  send the step again.
- The **token** of a waiting sign-in stays in the client's memory and goes with each step. `startAgain()`
  gives it up. A host that keeps the sign-in in a cookie sends no token.
- When giving up a call that could sign the person in, wait for it to finish before calling `startAgain()`.
  Skip this after `offer()` or `passkeyChallenge()`, which may have answered for an existing session.
- A **passkey**: `passkeyChallenge()` answers a `SignInChallenge` (WebAuthn's options as JSON text) or a
  refusal; send the browser's answer, as JSON text, with `passkey(answer, handle: challenge.handle)`.
- A **step of your own**: `signIn.step('name', body)` is sent and read as any other.
- **After signing in** `data` is whatever the host sends, such as its own session.

The crate's example `sign_in_server.rs` (`crates/coqui-access-signin/examples/`) is a whole host: one route a
call, `POST /sign-in/<call>`.

## Signing one device in from another

Nobody types a password on a television:

- **A television asks.** It shows a short code and a QR code of the page a signed-in person
  approves on. When they approve, the television is signed in as them.
- **A telephone takes an offer.** A signed-in page shows a QR code; the telephone scans it,
  shows a code to compare, and is signed in once the person confirms on that page.

`Pairing` is the device's side and `PairingApprover` the signed-in person's. Neither draws anything.

### Sending requests

As above, one function takes a request and answers the host's reply as plain data. It throws when the
request failed:

```dart
import 'dart:async';
import 'dart:convert';

import 'package:coqui_access/pairing.dart';
import 'package:http/http.dart' as http;

final client = http.Client();
final host = Uri.parse('https://host.example/');

Future<Object?> send(PairingRequest request) async {
  final reply = await client
      .post(
        host.resolve('pairing/${request.call.name}'),
        headers: {'content-type': 'application/json'},
        body: jsonEncode(request.body),
      )
      // Nothing else ends a request that never answers.
      .timeout(const Duration(seconds: 15));
  if (reply.statusCode != 200) {
    throw Exception('${request.call.name}: status ${reply.statusCode}');
  }
  return jsonDecode(utf8.decode(reply.bodyBytes));
}

final pairing = Pairing(send: send);
```

### The television

```dart
StreamSubscription<PairingState> signInTelevision(Screen screen) =>
    pairing.ask('Living room television').listen((state) {
      switch (state) {
        case PairingCodeShown(:final code, :final until):
          screen.code(
            text: formatPairingCode(code), // ABC-123
            qr: pairingLink('https://host.example/pair', code),
            until: until,
          );
        case PairingFull(:final againIn):
          screen.say('Busy. Trying again in ${againIn.inSeconds} s.');
        case PairingFailed(:final shown):
          // Sent again by itself; the code stays while it lasts.
          screen.offline(keepCode: shown != null);
        case PairingSignedIn(:final reply):
          screen.signedIn(session: reply['session'] as String);
        case PairingDenied():
          screen.say('Refused.'); // Ask again only when the person wants to.
        case PairingCompareShown() || PairingOfferNotTaken() || PairingEnded():
          break; // The telephone's alone.
      }
    });
```

A code that ends is followed by a new one, shown as another `PairingCodeShown`. When the screen
is left, `await subscription.cancel()`: that stops everything and tells the host once.

### The telephone

```dart
StreamSubscription<PairingState>? scanned(Screen screen, String qr) {
  switch (readPairingLink(qr)) {
    case ScannedOffer(:final offer):
      return pairing.take(offer, "Ana's telephone").listen((state) {
        switch (state) {
          case PairingCompareShown(:final compare):
            screen.say(
              'Does the page show ${formatPairingCode(compare)}? '
              'Approve it there.',
            );
          case PairingSignedIn(:final reply):
            screen.signedIn(session: reply['session'] as String);
          case PairingDenied():
            screen.say('Refused.');
          case PairingOfferNotTaken():
            screen.say(
              'Somebody else may have taken it. Refuse it on the page.',
            );
          case PairingEnded():
            screen.say('It ended. Scan a new code.');
          case PairingFailed():
            screen.offline(keepCode: true);
          case PairingCodeShown() || PairingFull():
            break; // The television's alone.
        }
      });
    case ScannedCode(:final code):
      // A television's code: open the page where the person approves it.
      screen.approve(code);
    case null:
      screen.say('This is no pairing code.');
  }
  return null;
}
```

`Screen`, above, stands for your user interface.

### The page a person approves on

`PairingApprover` holds the calls and the state of the page; what it looks like is yours. As for the
device, one function sends a request, here as the signed-in person (a browser adds their cookie by
itself). What it throws for a person who is not signed in reaches the page as it is:

```dart
final class NotSignedIn implements Exception {}

Future<Object?> sendAsPerson(PairingApproverRequest request) async {
  final reply = await client
      .post(
        host.resolve('pairing/${request.call.name}'),
        headers: {'content-type': 'application/json'},
        body: jsonEncode(request.body),
      )
      .timeout(const Duration(seconds: 15));
  if (reply.statusCode == 401) throw NotSignedIn();
  if (reply.statusCode != 200) {
    throw Exception('${request.call.name}: status ${reply.statusCode}');
  }
  return jsonDecode(utf8.decode(reply.bodyBytes));
}

final approver = PairingApprover(send: sendAsPerson);
```

`approver.find(code)` looks up a device's code, and `approver.offer()` makes an offer to show as a QR
code. Both answer the same kind of stream:

```dart
StreamSubscription<PairingApproverState> follow(
  Screen screen,
  Stream<PairingApproverState> states,
) => states.listen((state) {
  switch (state) {
    case PairingOfferShown(:final offer, :final until):
      screen.qr(
        pairingOfferLink('https://host.example/pair', offer),
        until: until,
      );
    case PairingDeviceShown(:final request):
      screen.confirm(
        // Ask: does the device in front of you show this code?
        name: request.device,
        address: request.address,
        code: formatPairingCode(request.compare ?? request.code!),
        yes: () => approver.approve(request),
        no: () => approver.deny(request),
      );
    case PairingApproved() || PairingFetched():
      screen.say('Approved. Waiting for the device.');
    case PairingDeviceSignedIn(:final request):
      screen.say('${request.device} signed in.');
    case PairingRequestDenied():
      screen.say('Refused.');
    case PairingRequestEnded():
      screen.say('It ended.'); // Offer again only when the person asks.
    case PairingNotFound():
      screen.say('No such code.');
    case PairingLookupRefused(:final againIn):
      screen.say('Too many wrong codes. Wait ${againIn.inSeconds} s.');
    case PairingApproverFailed(:final error, :final shown):
      // Sent again by itself; cancel when the person has to sign in.
      if (error is NotSignedIn) {
        screen.signInAgain();
      } else {
        screen.offline(keep: shown != null);
      }
  }
});
```

- A code goes to the host as the person typed it: the host ignores case, spaces and dashes, and reads
  I and L as 1 and O as 0.
- `approve` and `deny` take the request of the state the person was shown, so they never answer for
  another device. They answer `false` when it was no longer possible, and throw when the request failed.
- The stream ends by itself once the device signed in, was refused, or the request ended. When the page
  is left, `await subscription.cancel()`.

### Signing in first

Somebody who points a telephone's camera at a television may not be signed in on the telephone. Read
the link when the page opens, before anything navigates, keep what it carries, and go on once they are:

```dart
Future<void> opened(Screen screen, String address) async {
  switch (readPairingLink(address)) {
    case final ScannedCode scanned:
      screen.clearFragment();
      await screen.signedInPerson();
      follow(screen, approver.find(scanned.code));
    case ScannedOffer(:final offer):
      // This telephone is the device to sign in: nobody signs in first.
      pairing.take(offer, 'Telephone').listen(screen.taking);
    case null:
      screen.typeCode();
  }
}
```

Where signing in leaves the page (another site signs the person in), keep the code in the storage of
that tab, such as `sessionStorage`, and remove it once read. Never put a code or an offer in a query
string, in the address to come back to, or in a log.

`Screen`, above, stands for your user interface.

### What the host does

One route per `PairingCall` and per `PairingApproverCall`, each taking the request's `body` and
calling the method of `Pairings` of the same name. The kit's example `pairing_server.rs`
(`crates/coqui-access-kit/examples/`) is a whole one.

The device's routes:

| Route | Body | Reply |
| --- | --- | --- |
| `ask` | `{name}` | `Asking` as a value |
| `take` | `{offer, name}` | `Asked` as a value, or `null` |
| `poll` | `{token}` | `Polled` as a value; for an approval, the host's own reply |
| `cancel` | `{token}` | anything |

The signed-in person's routes, where the host takes who asks from their session, never from the body:

| Route | Body | Reply |
| --- | --- | --- |
| `find` | `{code}` | `Lookup` as a value |
| `offer` | `{}` | `Offered` as a value |
| `request` | `{id}` | `Request` as a value, or `null` |
| `approve`, `deny` | the request as it was shown | `true` or `false` |

- **On an approval** the host looks the person up, asks its sign-in policy, issues a session,
  calls `signed_in`, and replies `{"kind": "approved", ...}` with whatever the device needs:
  its own session, never `Approved`. The whole reply arrives in `PairingSignedIn.reply`.
- **A browser** on another origin needs the routes to allow it (CORS).
- **With a cookie** signing the person in, their routes check the request's origin.

### The links

`pairingLink(page, code)` puts the code in the fragment, which no server or proxy is sent. The page a
person approves on shows the device's name, address and code, and asks whether that code is on the
screen in front of them: somebody can start a request on their own device and send the link.

For the telephone's direction the page shows a QR code of `pairingOfferLink(page, offer)`, or of the
same link from the kit's `offer_link`. `readPairingLink` tells the two kinds of link apart by `code=`
and `offer=`. An offer's link is a secret until the offer ends: show it to the signed-in person alone,
and keep it out of logs.

## Secrets

A password, a code, a key, a token and an offer each help to sign somebody in. They are sent in a request's body: keep them out of
logs, and out of every URL but the offer's own link. No `toString` of this package and no error of its own shows a password, a key, a token,
an offer, a code, a challenge, a device's name or address, or what a host replied. What your sender threw
is handed on as it was (`PairingFailed.error`, `PairingApproverFailed.error`, or the call's own error).
