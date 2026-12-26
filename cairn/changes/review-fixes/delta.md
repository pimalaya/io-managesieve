---
cairn: delta
change: review-fixes
---

## ADDED Requirements

### Requirement: Connection lost
`ManagesieveClientError::is_connection_lost` SHALL be true for every error leaving the stream out of step with the server: a network failure or a read deadline passed, the end of the stream, a line that does not lex or parse, `ResponseTooLarge`, an AUTHENTICATE cancellation not written or whose reply was not read whole (`CancelFailed`), a challenge left unanswered (`InvalidChallenge`), a greeting or a STARTTLS OK carrying more bytes, a failed connect or TLS upgrade, a failure of the implementor's transport, and `ConnectionLost`. It SHALL be false for a NO or a BYE completion read whole, and for a refusal before any write.

`ManagesieveClientStd` SHALL refuse every command after such an error with `ManagesieveClientError::ConnectionLost`, without writing it, until a new client connects. The client traits SHALL document that an application implementing `run` on its own host does the same, with `is_connection_lost`.

#### Scenario: A response late past the read deadline
- GIVEN a command failing at its read deadline, its response arriving after
- WHEN the next command is asked of the std client
- THEN it fails with `ConnectionLost`, nothing is written, and the late response answers nothing

### Requirement: Upgrade after STARTTLS
The `starttls` command of the client traits SHALL document the upgrade a caller runs after it: io-free's `tls_upgrade` through `run` under the same handle, then `greeting`, the server sending its capabilities anew over TLS.

## MODIFIED Requirements

### Requirement: Stale lines
The whole logical lines read before a command is written SHALL answer nothing: the exchange SHALL skip them before writing. The same SHALL hold before each client response of AUTHENTICATE and before the `"*"` cancelling it. A BYE completion among them SHALL end the command, or the exchange, without writing, the read taking it as the completion. A line not read whole, or one that does not parse, SHALL be left for the read.

#### Scenario: A completion read early
- GIVEN a read bringing a response and, past it, a data line and a NO
- WHEN the next command is written and its OK read
- THEN the command completes on its own OK, and the early lines are gone

#### Scenario: A completion buffered with a challenge
- GIVEN a read bringing an AUTHENTICATE challenge and, past it, an OK
- WHEN the client response is written
- THEN the OK is skipped, and the exchange reads what the server sends after the response

### Requirement: Incremental reading
A coroutine reading a response SHALL read each byte once: a logical line arriving over several reads SHALL be searched for its line ending, lexed and copied a single time, and a line already read SHALL be consumed from the host's buffer.

`managesieve_response_read` and the authentication exchange SHALL share one line reader. A response SHALL fail with `ResponseTooLarge` once its bytes, the lines already read included, reach `MAX_RESPONSE` before its completion, without asking a further read, and when its completion ends past `MAX_RESPONSE`, so that the same bytes fail however the reads split them; in the authentication exchange the bound applies to the line being read.

### Requirement: Documented exchanges
Every command module SHALL open with an example driving its coroutine through an io-free `Pump`, compiled as a doctest, since driving that loop correctly is the whole contract. Each example SHALL state the stream the coroutine needs (connected, TLS negotiated, the greeting read, the session authenticated), and every example and doc test SHALL read into a buffer limited to twice `MAX_RESPONSE`, as the std client does, so a legal response cannot make it fail. The AUTHENTICATE example SHALL read the greeting first.

### Requirement: Server-first mechanisms
A mechanism answering the first resume with `WantsRead` SHALL send its command bare and feed the server's first challenge back. An OK before that challenge SHALL fail the exchange with `UnexpectedOk`, whatever the mechanism would accept: io-sasl's CRAM-MD5 completes on `Done` in any state. LOGIN SHALL be treated as server-first whatever the options say, since RFC 5804 section 2.1 tells servers to reject an initial response for a mechanism that speaks second.

### Requirement: Cancellation
When a mechanism refuses what the server said, the coroutine SHALL send the `"*"` string RFC 5804 section 2.1 gives clients, read the reply and discard it, then report the mechanism's failure. A caller is left with a session it can keep using rather than a stream out of step with its server. A `"*"` not written, or a reply not read whole, SHALL fail with `CancelFailed`, carrying the mechanism's failure and the cause, the stream being out of step.

### Requirement: Blocking implementation
`ManagesieveClientStd` SHALL run on pimalaya-stream's `NetHost`, holding the handle of the stream its session opened and a read buffer living as long as that stream. It SHALL be built by `connect` only, and SHALL refuse every command once one lost the connection (see "Connection lost").

### Requirement: Read deadline
`ManagesieveClientStdConnectOptions::read_timeout` SHALL bound every read of the std client, `MANAGESIEVE_READ_TIMEOUT` (60 s) by default, `None` waiting for ever; a read past it SHALL fail the command with the host's `TimedOut` and lose the connection. It bounds reads only: the TLS handshake and writes wait as pimalaya-stream's `NetHost` does, and the docs SHALL say so.
