# Signing a device in from another one

A television has no keyboard worth typing a password on. `coqui_access_kit::pairing` lets a
person who is already signed in somewhere approve it instead. The device is signed in as the
person who approved, by that approval and nothing else.

There are two directions:

| Who starts | What is shown | What the person does |
| --- | --- | --- |
| The device (a television) | a short code, and a QR code of `link(page, code)` | opens the page signed in, types the code or scans it, sees who asks, approves |
| The person's page | a QR code of `offer_link(page, offer)` | scans it with the telephone, compares the code on both screens, approves on the page |

## What allows it

The sign-in it makes has one step, the method `approved`, whose provider is `asked` or
`offered` after the direction. A deployment that writes [sign-in rules](sign-in.md#the-rules-provider)
says where that is enough:

```toml
[[sign_in_policy.config.rule]]
allow = [["password"], ["approved"]]
```

A rule that does not name `approved` never completes with it.

A session made this way may not approve another device by default. `PairingLimits::approvers`
set to `offered` lets a telephone that scanned a page's offer do so, and `any` every device,
televisions too.

A person's own app may approve, also when the host marks its session as a program's (`SignedIn::program`): the person
signed in to it with a password, a passkey or a code. A program's session made by a key, a certificate, a Kerberos
ticket or a proxy's word alone never may, since nobody need be there.

## What the host does

The library has no routes. The host gives each call one of its own, over TLS:

| Caller | Call | Answers |
| --- | --- | --- |
| Device | `ask(about)` | `Asked`: a token, a code to show, how long it lasts; or `Full` |
| Device | `take(offer, about)` | `Asked` with a comparison code to show; `None` when the offer is gone or was taken |
| Device | `poll(token, stands)` | `Waiting`, `Approved` once, `Denied` or `Gone` |
| Device | `cancel(token)` | the request is over |
| Person | `find(by, from, code)` | the request behind a typed code |
| Person | `offer(by)`, `request(by, id)` | an offer, and which device took it |
| Person | `approve(by, request)`, `deny(by, request)` | whether it was still open |

When `poll` answers `Approved`, the host

1. looks the person up again and asks the [sign-in policy](sign-in.md), with the steps in
   `approved.signed_in`;
2. issues an ordinary session with `Sessions::issue`;
3. calls `signed_in` with the session's id, so that the approving page can say that it is done;
4. sends the device its session, never the `Approved` value itself.

That reply is `{"kind":"approved",...}` with the session beside `kind`. It is not the `done` of a
[sign-in's answers](sign-in.md#what-a-sign-in-answers), which carries the host's own under `data`.

An answer that is lost on the way is not repeated: the device starts again.

## What the pages have to show

- **The page a person approves on shows the device's name, its address and its code, and asks
  whether that code is on their own screen.** Somebody can start on a device of their own and
  send another person the link. The name is only what the device says of itself.
- **Whoever sees an offer can take it.** The device that took it shows a comparison code
  (`Asked::compare`), the page shows the same (`Request::compare`), and the person approves
  only if both agree.
- A device whose `take` answers `None` says that somebody else may have taken the offer, and
  that the person should refuse it on the page.

## What to keep secret

- The token belongs to the device alone: in the body of a request, never in an address or a log.
- An offer's link is a secret until the offer ends. It carries the offer behind the `#`, which a
  browser sends to no server.
- The calls that change something for a signed-in person check the request's origin
  (`cookie::own_page`), and so does a polling route that sets a cookie.

## Time

The clock of a machine that shows the time may be wrong by years. Both pages, the device's and
the approving person's, count from `left_s`, the seconds left when the server answered, and
never compare `ends` with their own clock. The device has it in `Asked` and `Polled::Waiting`,
the person's page in `Offered` and `Request`. `approve` and `deny` do not read the one in the
`Request` handed back. A request lasts five minutes by default (`lasts_s`), and a device asks
again every three seconds (`again_s`).

## In Dart

The package `coqui_access` (`bindings/dart/coqui_access`) has both sides, over requests the
application makes and with nothing drawn. Its README has a whole example of each, and the kit's
example `pairing_server` is a host to try them against.

| | The device | The signed-in person's page |
| --- | --- | --- |
| Class | `Pairing` | `PairingApprover` |
| Starts with | `ask(name)` shows a code; `take(offer, name)` takes a scanned offer | `find(code)` looks up a device's code; `offer()` makes an offer |
| States | code or comparison code to show, signed in, denied | who asks, approved, fetched, signed in, denied, ended |
| Then | polls until answered | `approve(request)` or `deny(request)`; follows the request until the device signed in |

Both read a scanned link with `readPairingLink`, send a failed request again with growing pauses,
and stop every timer when the subscription is cancelled. An offer that ended is followed by a new
one only when the page asks for it.

### Signing in first

A person who points a telephone's camera at a television's code may have to sign in before the
page can ask anything. The page reads the link as it opens, keeps the `ScannedPairing`, signs the
person in, and then goes on:

```dart
final scanned = readPairingLink(address); // before anything navigates
await signIn();                           // the application's own
if (scanned case ScannedCode(:final code)) {
  approver.find(code).listen(showOnPage); // the application's own
}
```

Where signing in leaves the page, the code is kept in the storage of that tab and removed once
read: never in a query string, in the address to come back to, or in a log. An offer works the
same way, though the telephone that takes one needs no sign-in first.
