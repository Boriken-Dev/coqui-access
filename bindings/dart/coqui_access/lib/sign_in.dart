// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

/// The client's side of signing in, against a host that answers as
/// `coqui_access_signin::SignInReply`.
///
/// [SignInClient] makes the calls (a password, a code, a passkey and the rest),
/// reads each answer as a [SignInReply] and keeps the waiting sign-in's token
/// between steps. The application sends the requests ([SignInSend]); this
/// library holds no HTTP client, no format and no screen.
library;

export 'src/sign_in_client.dart';
export 'src/sign_in_replies.dart';
export 'src/sign_in_request.dart';
