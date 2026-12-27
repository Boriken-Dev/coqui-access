# coqui_access (Dart)

The device's side of signing one device in from another, for a host built on
[`coqui_access_kit::pairing`](https://github.com/Boriken-Dev/coqui-access). Nobody types a
password on a television:

- **A television asks.** It shows a short code and a QR code of the page a signed-in person
  approves on. When they approve, the television is signed in as them.
- **A telephone takes an offer.** A signed-in page shows a QR code; the telephone scans it,
  shows a code to compare, and is signed in once the person confirms on that page.

Plain Dart: no Flutter, no `dart:ffi`, no native library, no dependency. It runs on Android
(32-bit ARM included), iOS, desktop and the web (JavaScript and WebAssembly). Your application
sends the requests, so the address, the HTTP client, cookies and the format stay yours.

## Sending requests

One function takes a request and answers the host's reply as plain data. It throws when the
request failed. Here with `package:http` and JSON:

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

## The television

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

## The telephone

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

## What the host does

One route per `PairingCall`, each taking the request's `body` and calling the method of
`Pairings` of the same name. The kit's example `pairing_server.rs`
(`crates/coqui-access-kit/examples/`) is a whole one.

| Route | Body | Reply |
| --- | --- | --- |
| `ask` | `{name}` | `Asking` as a value, with `left_s` |
| `take` | `{offer, name}` | `Asked` as a value with `left_s`, or `null` |
| `poll` | `{token}` | `Polled` as a value; for an approval, the host's own reply |
| `cancel` | `{token}` | anything |

- **On an approval** the host looks the person up, asks its sign-in policy, issues a session,
  calls `signed_in`, and replies `{"kind": "approved", ...}` with whatever the device needs:
  its own session, never `Approved`. The whole reply arrives in `PairingSignedIn.reply`.
- **Send `left_s`.** `Asked.ends` is a time by the server's clock, and a television's clock may
  be wrong by years, so this package never compares the two. Add to the `ask` and `take`
  replies `left_s`: `ends` less the server's time now, in whole seconds. Without it a code is
  shown with no time (`until` is `null`) and stays on the screen until the host says it is gone.
- **A browser** on another origin needs the routes to allow it (CORS).

## The page a person approves on

`pairingLink(page, code)` puts the code in the fragment, which no server or proxy is sent. The
page must keep it before sending anybody to sign in, show the device's name, address and code,
and ask whether that code is on the screen in front of them: somebody can start a request on
their own device and send the link.

For the telephone's direction the page shows the offer as a QR code of
`pairingLink(page, offer)`, or of a link with `#offer=`; `readPairingLink` reads both.

## Secrets

A token and an offer sign a device in. They are sent in a request's body: keep them out of
URLs and logs. No `toString` of this package and no error of its own shows a token, an offer, a
code or a host's reply. `PairingFailed.error` is what your sender threw, as it was.
