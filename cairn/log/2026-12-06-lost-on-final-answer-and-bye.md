---
cairn: log
change: lost-on-final-answer-and-bye
landed: 2026-12-06
---

# Lost on the final answer and on a BYE

Two fixes of `ManagesieveClientError::is_connection_lost` from the coroutine-v2 audit of 2026-12-06, after which `ManagesieveClientStd` refuses every command where it went on running them.

A mechanism failing on the OK ending AUTHENTICATE returned the error a challenge refused and cancelled returns (`Scram(ServerSignatureMismatch)`, `InvalidBase64`), so no classing by variant could tell a session the server holds unverified from one cancelled properly. `managesieve_authenticate` now wraps that failure in `ManagesieveAuthenticateError::Unverified`: a final SASL response that is not base64, a mechanism refusing it, a mechanism refusing the end of the exchange. It prints the failure it holds, then `after the server accepted the exchange`, and returns that failure's source. `is_connection_lost` classes every variant of the AUTHENTICATE error by name, with no wildcard: `Unverified` and `ParseResponse` (never built by the coroutine, a line that does not parse) join what was lost before, and a NO, `UnsupportedMechanism`, `UnexpectedOk`, `InvalidBase64` and the mechanism failures, returned bare before any write or after a cancellation read whole, are kept as they were.

A BYE completion loses the connection, whichever command it answered: the fifteen commands with a `Rejected` variant, the capabilities AUTHENTICATE reads back, and the greeting, STARTTLS and AUTHENTICATE of the session opening. LOGOUT returns what it returned. The raw passthrough returns a BYE in its response, not in an error, so the std client does not see it: its caller reads the status. A BYE answering the `"*"` cancelling an AUTHENTICATE is still thrown away with the reply, the mechanism's failure returned bare.

Capabilities moved: authentication ("End of exchange" modified), client ("Connection lost" modified).

Verified: `client::tests::a_wrong_server_signature_fails_every_later_command`, `a_final_answer_not_decoded_loses_the_connection`, `a_bye_fails_every_later_command`, `a_bye_loses_the_connection_whichever_command_it_answers`, `a_bye_loses_the_connection_at_every_step_of_the_opening` and `rfc5804::authenticate::tests::a_wrong_server_signature_says_the_server_accepted` and `a_final_answer_not_decoded_says_the_server_accepted` added, each failing on the code before its fix; `a_refused_authentication_keeps_the_connection` added as the control. The table test, renamed `the_connection_is_lost_out_of_step_or_closed_only`, moved its BYE from the kept list to the lost one. The refusal tests run the std client on a local socket, as their siblings do, since the scripted host answers no `NetHost`. `cargo fmt --check`, clippy with `-D warnings` on all targets and features, `cargo doc` with warnings denied, and `cargo test` on the six feature sets CI builds (all features, none, `client`, `client,url`, `std`, default).
