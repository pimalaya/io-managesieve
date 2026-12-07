---
cairn: log
change: one-command-error
landed: 2026-12-07
---

# One command error

The owner's ruling of 2026-12-06, one error type per protocol for the command errors made only of the shared variants, applied to this crate first, as the template io-imap and io-smtp copy.

`send::ManagesieveCommandError { command, failure }` is the error of the eleven commands with no failure of their own: CAPABILITY, LOGOUT, NOOP, UNAUTHENTICATE, HAVESPACE, LISTSCRIPTS, PUTSCRIPT, CHECKSCRIPT, SETACTIVE, DELETESCRIPT and RENAMESCRIPT. `failure` is a `ManagesieveCommandFailure`, `Rejected(ManagesieveCompletion)` or `Send(ManagesieveCommandSendError)`. Their eleven enums are gone (`ManagesieveCapabilityGetError`, `ManagesieveLogoutError`, `ManagesieveNoopError`, `ManagesieveUnauthenticateError`, `ManagesieveHaveSpaceError`, `ManagesieveScriptListError`, `ManagesieveScriptPutError`, `ManagesieveScriptCheckError`, `ManagesieveScriptActivateError`, `ManagesieveScriptDeleteError`, `ManagesieveScriptRenameError`). The messages are the ones of before to the letter and the send error is still the source, so no chain moved. What each removed `Rejected` variant said of its command (the codes to expect, what a NO means) moved to the doc of its coroutine.

The crate-private `send::managesieve_send_ok` sends, names the command and turns a NO or BYE into the rejection: the twelve coroutines running on it (the eleven and GETSCRIPT) no longer call `into_result` themselves, and nothing else builds the common error. `ManagesieveScriptGetError` is `Command(ManagesieveCommandError)` and `MissingScript`. `ManagesieveAuthenticateError::Capability` holds the common error, and keeps its `From`: it is the only variant of that enum holding it. STARTTLS (it checks the injection between the send and the status), the greeting (it writes nothing), AUTHENTICATE (it reads line by line) and the raw passthrough (it never rejects) keep their shape.

`ManagesieveClientError` went from 21 variants to 11 and from 17 `From` impls to 7: `Command(ManagesieveCommandError)` stands for the eleven. `is_connection_lost` answers what it answered. Its last match names every variant of the client error and of the errors it holds, each arm with its own answer, where it ended in a wildcard. The private `rejection` names every variant of the client error and keeps a wildcard over the payloads it does not read: naming them would list the variants of the AUTHENTICATE error a second time, for a helper feeding one check.

`ManagesieveClientAsync` says, as io-imap's does, that a `run` future dropped before it completes leaves the response of its command on the stream, and points at io-free's `RunGuard`. The link needed io-free locked on 840cad1 (it was on 45a7cce): one line of Cargo.lock moved.

Capabilities moved: coroutines ("Error shape" modified), client ("Client error" added, "Connection lost" modified).

Verified: `client::tests::a_failed_command_names_itself_and_says_each_level_once` was written first and passed on the code before the change, then unchanged after it: thirteen commands through the scripted client against a NO, a BYE and a read timing out, the chain of messages and the lost connection asserted, no per-command type named. A label typed wrong turns it red (seen with `RENAME` for `RENAMESCRIPT`), and so does an error printing or sourcing another level, or a changed answer of `is_connection_lost`. Eleven rows joined `the_connection_is_lost_out_of_step_or_closed_only` for the arms the wildcard covered, seen passing on a copy of the code before the change. The tests naming a removed type changed their constructor only, their expected values untouched; the three client tests that matched a per-command variant now match `command` too. `cargo fmt --check`, clippy with `-D warnings` on all targets (all features, default, `client`), `cargo doc` with warnings denied on all features, and `cargo test` on the six feature sets CI builds: 185 tests on all features, 24 on none, 151 on `client`, 154 on `client,url`, 179 on `std`, 184 on the default set (183 before, the pin added).
