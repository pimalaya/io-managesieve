---
cairn: change
id: lost-on-final-answer-and-bye
status: landed
created: 2026-12-06
---

# Lost on the final answer and on a BYE

## Why

The coroutine-v2 audit of 2026-12-06 found two errors `ManagesieveClientError::is_connection_lost` answers false for, after which `ManagesieveClientStd` goes on accepting commands on a session it must not use.

A mechanism failing on the OK ending AUTHENTICATE (a SCRAM server signature that does not verify, a final SASL response that is not base64) leaves the server holding an authenticated session whose proof the client refused. The exchange returns the same error a challenge refused and cancelled properly returns, so nothing tells the two apart: the first must lose the connection, the second keeps it. io-smtp classes the same case as lost.

A server may close the session at any time with a BYE completion (RFC 5804 section 1.3). The command takes it as its rejection, and the next one is written to a closed stream and fails with a misleading end of stream.

## What

- `managesieve_authenticate` wraps a failure on the server's final answer in a new `ManagesieveAuthenticateError::Unverified`, holding the failure: a final SASL response that does not decode, a mechanism refusing it, a mechanism refusing the end of the exchange. A failure before the command is written, or on a challenge then cancelled, is returned bare as before.
- `is_connection_lost` classes every variant of the AUTHENTICATE error by name, with no wildcard: `Unverified` is lost, with what was lost before; a NO, a refusal before any write, an early OK and a failure cancelled properly are kept.
- `is_connection_lost` is true for an error carrying a BYE completion, whichever command or step of the session opening it answered. LOGOUT returns what it returned.
- The raw passthrough returns a BYE in its response, not in an error: nothing changes for it.
