// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Reading decoded plain data, for the replies of every library of this package.
// Each names its own error through [Refuse]; no message holds what a reply carried.

/// Makes the error a library throws for a reply it cannot read.
typedef Refuse = Exception Function(String message);

/// The [what] reply as a map.
Map<Object?, Object?> mapOf(Object? data, String what, Refuse refuse) =>
    data is Map ? data : throw refuse('the $what reply is not a map');

/// The text under [key], which must be there and not empty.
String textOf(
  Map<Object?, Object?> map,
  String key,
  String what,
  Refuse refuse,
) {
  final value = map[key];
  if (value is String && value.isNotEmpty) return value;
  throw refuse('the $what reply has no text `$key`');
}

/// A whole number, `null` for anything else. A browser's own JSON reader hands
/// a whole number over as a double.
int? wholeNumber(Object? value) =>
    value is num && value.isFinite && value == value.truncateToDouble()
    ? value.toInt()
    : null;
