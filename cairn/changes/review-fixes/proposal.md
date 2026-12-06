---
cairn: change
id: review-fixes
status: landed
created: 2026-12-05
---

# Fixes from the fresh review of the io-free port

A fresh reviewer read the `coroutine-v2` port (change coroutine-v2, landed) and proved each finding below with a failing test; the controller confirmed them and decided the fixes. They share one root: ManageSieve has no tags, so a response is only ever the one following its command, and every path letting a response answer the wrong command, or a command run on a stream left mid-response, breaks the session silently.

## What

- **Connection lost.** A command failing after its write (a network failure or a read deadline passed, the end of the stream, a line that does not lex or parse, `ResponseTooLarge`, an AUTHENTICATE cancellation not read whole) leaves the rest of its response on the stream, where it answers the next command. `ManagesieveClientError::is_connection_lost` tells those errors, and `ManagesieveClientStd` refuses every command after one with `ManagesieveClientError::ConnectionLost`, unwritten, until a new client connects. The trait documents that an application implementing `run` on its own host does the same. A cancellation not written or not read whole becomes `ManagesieveAuthenticateError::CancelFailed`, carrying the mechanism's failure and the cause, so the error says the stream is out of step.
- **AUTHENTICATE stale lines.** The crate's "Stale lines" rule applies before each client response and before the `"*"`, not only before the command: a completion buffered with a challenge was sent before the response it would answer. A server-first mechanism refuses an OK before its challenge (`UnexpectedOk`): io-sasl's CRAM-MD5 accepts `Done` in any state and stays unchanged, the guard lives here.
- **BYE before a command.** A BYE already read ends the command, AUTHENTICATE and its client responses included, without writing: a write failing on the closed stream no longer hides it.
- **Response bound.** `MAX_RESPONSE` no longer depends on how reads split the bytes: a completion ending past it fails as an incomplete one reaching it does.
- **Docs.** `starttls()` names the upgrade path (`run` over io-free's `tls_upgrade`, then `greeting`), with a test reading the capabilities again over the upgraded stream; the AUTHENTICATE example reads the greeting first; every example and doc test sizes its read buffer limit to twice `MAX_RESPONSE`, as the std client does; the command modules state again, as master did, the stream they need; the `read_timeout` docs and CHANGELOG say it bounds reads only.
- **Weak tests.** `a_connected_client_runs_its_commands_on_the_opened_handle` opens a first connection so the session's handle is not `Handle(0)`; the ANONYMOUS half of `every_mechanism_disclosing_a_credential_is_refused_over_cleartext` asserts the exact write.

## Not in this change

The read deadline bounds neither the TLS handshake nor writes: that lives in pimalaya-stream's `NetHost`, out of this repository. The trait pair sits behind `std`, so an application implementing `run` pulls pimalaya-stream, rand and url. Both are left for the owner in tasks.md.
