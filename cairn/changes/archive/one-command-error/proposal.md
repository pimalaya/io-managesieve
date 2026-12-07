---
cairn: change
id: one-command-error
status: landed
created: 2026-12-07
---

# One command error

## Why

The owner ruled on 2026-12-06: one error type per protocol for the command errors made only of the shared variants, the others wrapping it.

Eleven of the seventeen coroutine errors of this crate held `Rejected(ManagesieveCompletion)` and `Send(ManagesieveCommandSendError)` and nothing else, each with its own `Display`, `Error` and `From`, and `ManagesieveClientError` held for each a variant, two arms, a `From` and a line of its `rejection`. The eleven blocks said the same thing but for the name of the command.

io-managesieve goes first: it is the smallest of the three crates the ruling touches, and the template io-imap and io-smtp copy.

## What

- `send::ManagesieveCommandError { command: &'static str, failure: ManagesieveCommandFailure }` and `send::ManagesieveCommandFailure`, holding `Rejected(ManagesieveCompletion)` or `Send(ManagesieveCommandSendError)`. The struct prints the messages of before to the letter (`ManageSieve NOOP failed: NO ...`, `ManageSieve NOOP failed`) and returns the exchange error as its source, so no chain moves. `ManagesieveCommandError::rejection` gives the NO or BYE completion.
- `send::managesieve_send_ok(io, handle, name, command)`, crate-private: it sends, names the command and turns a NO or BYE into the rejection. It is the only place building the common error for the commands running on it. `managesieve_send` stays as it is.
- The eleven enums of CAPABILITY, LOGOUT, NOOP, UNAUTHENTICATE, HAVESPACE, LISTSCRIPTS, PUTSCRIPT, CHECKSCRIPT, SETACTIVE, DELETESCRIPT and RENAMESCRIPT go: their coroutines return the common error.
- `ManagesieveScriptGetError` holds it in a `Command` variant, beside `MissingScript`.
- `ManagesieveAuthenticateError::Capability` holds it, for the CAPABILITY following the exchange.
- STARTTLS, the greeting, AUTHENTICATE and the raw passthrough keep their shape: they check or read the stream themselves, between the send and the status or without one.
- `ManagesieveClientError` holds one `Command(ManagesieveCommandError)` in place of the eleven variants, with one `From`. `is_connection_lost` answers as before, and names every variant of the client error and of the errors it holds, with no wildcard; the private `rejection` names every variant of the client error.
- The async client trait says what a `run` future dropped before it completes leaves on the stream, and points at io-free's `RunGuard`. io-free is locked on 840cad1 for it.

## Out of scope

- Renaming `ManagesieveCommandSendError` to `ManagesieveSendError`, as io-imap has `ImapSendError`: the design pass of 2026-12-07 names it as fitting the same breaking release, not as needed.
- The names (`ManagesieveCommandError`, `ManagesieveCommandFailure`, `command`, `failure`, `Command`) are the design's, which the owner has not confirmed yet.
