---
cairn: spec
capability: coroutines
status: current
---

# Coroutines

Every ManageSieve exchange is exposed as an I/O-free coroutine: a resumable state machine emitting read and write requests instead of performing I/O. The caller owns the socket and pumps the coroutine. The contract is shared by every command and lives in the crate-root `coroutine` module.

### Requirement: Coroutine contract
Each command SHALL be an `async fn(io, handle, ..)` returning `Result<Output, Error>`, run by a host through io-free's `Pump`, which answers each request: a read into the host's own buffer, a write, a connect, a TLS upgrade.

### Requirement: Base exchanges
`send::managesieve_response_read` SHALL own the read side alone, for the greeting and the capability response following a TLS upgrade, which arrive unprompted. `send::managesieve_send` SHALL be that read with a write in front of it, and every command SHALL run on it, except the authentication exchange, which reads a line at a time because it answers each challenge before the response is over. Both SHALL return the parsed `ManagesieveResponse`.

### Requirement: Incremental reading
A coroutine reading a response SHALL read each byte once: a logical line arriving over several reads SHALL be searched for its line ending, lexed and copied a single time, and a line already read SHALL be consumed from the host's buffer.

`managesieve_response_read` and the authentication exchange SHALL share one line reader. A response SHALL fail with `ResponseTooLarge` once its bytes, the lines already read included, reach `MAX_RESPONSE` before its completion, without asking a further read, and when its completion ends past `MAX_RESPONSE`, so that the same bytes fail however the reads split them; in the authentication exchange the bound applies to the line being read.

### Requirement: Error shape
A command with no failure of its own (CAPABILITY, LOGOUT, NOOP, UNAUTHENTICATE, HAVESPACE, LISTSCRIPTS, PUTSCRIPT, CHECKSCRIPT, SETACTIVE, DELETESCRIPT, RENAMESCRIPT) SHALL fail with `send::ManagesieveCommandError`, written by hand with its own `Display` and `Error`: a struct holding `command`, the name of the command as its message prints it, and `failure`, a `ManagesieveCommandFailure`, either `Rejected(ManagesieveCompletion)` for a NO or BYE, or `Send`, wrapping the base exchange, whose `Net` variant carries the host's failure of a network request. It SHALL read `"ManageSieve <COMMAND> failed"`, a rejection printing its completion after the message. Those commands and GETSCRIPT SHALL run on one crate-private step, `send::managesieve_send_ok`, which sends, names the command and turns a NO or BYE into the rejection: no other code SHALL build the common error for them.

A command with a failure of its own SHALL declare its own error enum, written by hand the same way. It SHALL hold the common error in one `Command` variant when it runs on that step (GETSCRIPT, beside `MissingScript`), and SHALL keep its own `Rejected` and `Send` variants when it reads the stream itself or checks it between the send and the status (the greeting, STARTTLS, AUTHENTICATE; the raw passthrough has `Send` alone). `ManagesieveAuthenticateError::Capability` SHALL hold the common error of the CAPABILITY following the exchange.

A message SHALL say its own level only: a wrapped error SHALL be returned by `source()` and never printed by the error wrapping it, and a variant standing for a whole error of another coroutine SHALL print that error's message and return its source. RFC wire tokens SHALL keep their exact spelling.

#### Scenario: A read timing out
- GIVEN a NOOP whose read fails with the host's `TimedOut`
- WHEN its error chain is walked through `source()`
- THEN it reads `ManageSieve NOOP failed`, `ManageSieve command failed`, `Network request timed out`

### Requirement: Documented exchanges
Every command module SHALL open with an example driving its coroutine through an io-free `Pump`, compiled as a doctest, since driving that loop correctly is the whole contract. Each example SHALL state the stream the coroutine needs (connected, TLS negotiated, the greeting read, the session authenticated), and every example and doc test SHALL read into a buffer limited to twice `MAX_RESPONSE`, as the client module advises a catalogue to size `App::buffers`, so a legal response cannot make it fail. The AUTHENTICATE example SHALL read the greeting first.

### Requirement: Vocabulary and bounds
`coroutine::Managesieve` SHALL be the io-free vocabulary of the coroutines, embedding io-net's network group (`Net(group io_net::net_group)`) and io-random's `RandomBytes` (`Random`). Every command coroutine SHALL be an `async fn` taking an `Io` token and the `Handle` of its stream, bounded by `ManagesieveIo` (reads and writes), AUTHENTICATE by `ManagesieveAuthenticateIo` (plus io-random's `RandomIo`, whatever the features), and the session coroutines by `ManagesieveSessionIo` (plus connect and TLS upgrade), never by a concrete vocabulary, so an application's catalogue holding those requests runs them.

### Requirement: Command trace
`send::managesieve_send` SHALL trace the first line of a command only, and the count of the bytes after it: a literal following that line carries a script, which no log SHALL hold at any level. The authentication exchange SHALL trace none of the bytes it writes.

#### Scenario: A script stored
- GIVEN a logger capturing every level
- WHEN `script_put` and `script_check` send a script, after a PLAIN authentication
- THEN the PUTSCRIPT line is traced, and no line holds the script, the password or the payload carrying it
