// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

/// [code] in groups of at most four joined by dashes, for a screen: `ABC-123`.
/// The host reads a code typed with the dashes.
String formatPairingCode(String code) {
  final groups = (code.length + 3) ~/ 4;
  if (groups < 2) return code;
  final least = code.length ~/ groups;
  final longer = code.length % groups;
  final parts = <String>[];
  var at = 0;
  for (var group = 0; group < groups; group++) {
    final end = at + least + (group < longer ? 1 : 0);
    parts.add(code.substring(at, end));
    at = end;
  }
  return parts.join('-');
}

/// The address of the page a person approves on, carrying [code] in its
/// fragment, which no server or proxy is sent. [page] is the application's own
/// address, path and query included; one with a fragment keeps it, and [code]
/// joins it. The same as `coqui_access_kit::pairing::link`.
String pairingLink(String page, String code) => _inFragment(page, 'code', code);

/// What the QR code of an offer holds: [page] carrying [offer] in its fragment,
/// by the rules of [pairingLink]. The link is a secret until the offer ends.
/// The same as `coqui_access_kit::pairing::offer_link`.
String pairingOfferLink(String page, String offer) =>
    _inFragment(page, 'offer', offer);

String _inFragment(String page, String name, String value) {
  final hash = page.indexOf('#');
  final String joint;
  if (hash < 0) {
    joint = '#';
  } else {
    final fragment = page.substring(hash + 1);
    joint = fragment.isEmpty || fragment.endsWith('?') || fragment.endsWith('&')
        ? ''
        : fragment.contains('?')
        ? '&'
        : '?';
  }
  return '$page$joint$name=$value';
}

/// What a scanned link carries.
sealed class ScannedPairing {
  const ScannedPairing();
}

/// A device's code, for a signed-in person to look up and approve.
final class ScannedCode extends ScannedPairing {
  /// A link carrying [code].
  const ScannedCode(this.code);

  /// The code.
  final String code;

  @override
  String toString() => 'ScannedCode()';
}

/// A person's offer, for `Pairing.take`.
final class ScannedOffer extends ScannedPairing {
  /// A link carrying [offer].
  const ScannedOffer(this.offer);

  /// The offer: a secret.
  final String offer;

  @override
  String toString() => 'ScannedOffer()';
}

// The longest text the host reads as a code or an offer.
const _longest = 256;

/// The code or offer in the fragment of [link], as [pairingLink] and
/// [pairingOfferLink] put it there: the last `code=` or `offer=` of the
/// fragment, a code or an offer as that name says. `null` when the fragment
/// carries neither.
ScannedPairing? readPairingLink(String link) {
  final hash = link.indexOf('#');
  if (hash < 0) return null;
  for (final part in link.substring(hash + 1).split(RegExp('[?&]')).reversed) {
    final equals = part.indexOf('=');
    if (equals < 0) continue;
    final name = part.substring(0, equals);
    if (name != 'code' && name != 'offer') continue;
    final value = part.substring(equals + 1);
    if (value.isEmpty || value.length > _longest) return null;
    return name == 'offer' ? ScannedOffer(value) : ScannedCode(value);
  }
  return null;
}
