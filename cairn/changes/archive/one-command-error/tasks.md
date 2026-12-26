---
cairn: tasks
change: one-command-error
---

- [x] Pin written first and seen passing on the code before the change: `client::tests::a_failed_command_names_itself_and_says_each_level_once`, every command with no failure of its own, GETSCRIPT and the CAPABILITY following AUTHENTICATE, through the client, against a NO, a BYE and a read timing out, asserting the chain of messages and the lost connection, naming no per-command error type
- [x] Rows added to `the_connection_is_lost_out_of_step_or_closed_only` and seen passing on the code before the change: the greeting, STARTTLS and the raw passthrough failing on their exchange (lost), the greeting and STARTTLS answered NO, GETSCRIPT without a script, the refusals of the session opening before any write and the ALPN conflict (kept)
- [x] `ManagesieveCommandError`, `ManagesieveCommandFailure` and the crate-private `managesieve_send_ok` in the send module
- [x] The eleven coroutines return the common error, their enums removed, their tests changing their constructors only
- [x] `ManagesieveScriptGetError::Command`, `ManagesieveAuthenticateError::Capability` holding the common error
- [x] `ManagesieveClientError::Command` in place of the eleven variants, `is_connection_lost` and `rejection` with no wildcard over the client error
- [x] The sentence on a dropped `run` future on `ManagesieveClientAsync`, io-free locked on 840cad1
- [x] Docs (send module, crate header, HAVESPACE module), CHANGELOG, spec folded (coroutines "Error shape" modified, client "Client error" added and "Connection lost" modified), log written
- [x] Gate: fmt, clippy on all targets and features with warnings denied, the six feature sets, rustdoc with warnings denied
