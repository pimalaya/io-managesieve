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
Each command SHALL declare its own error enum, normalising to `"ManageSieve <COMMAND> failed: <cause>"`, with a `Rejected(ManagesieveCompletion)` variant for a NO or BYE and a `Send` variant wrapping the base exchange, whose `Net` variant carries the host's failure of a network request. RFC wire tokens SHALL keep their exact spelling.

### Requirement: Documented exchanges
Every command module SHALL open with an example driving its coroutine through an io-free `Pump`, compiled as a doctest, since driving that loop correctly is the whole contract. Each example SHALL state the stream the coroutine needs (connected, TLS negotiated, the greeting read, the session authenticated), and every example and doc test SHALL read into a buffer limited to twice `MAX_RESPONSE`, as the std client does, so a legal response cannot make it fail. The AUTHENTICATE example SHALL read the greeting first.

### Requirement: Vocabulary and bounds
`coroutine::Managesieve` SHALL be the io-free vocabulary of the coroutines, embedding io-free's network group (`Net(group io_free::net_group)`: `NetRead`, `NetWrite`, `NetConnect`, `NetTlsUpgrade` and `NetClose`), which pimalaya-stream's `NetHost::answer` answers whole. Every command coroutine SHALL be an `async fn` taking an `Io` token and the `Handle` of its stream, bounded by `ManagesieveIo` (reads and writes), and the session coroutines by `ManagesieveSessionIo` (plus connect and TLS upgrade), never by a concrete vocabulary, so an application's own vocabulary holding those requests runs them.
