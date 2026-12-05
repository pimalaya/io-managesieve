---
cairn: delta
change: coroutine-v2
---

## ADDED Requirements

### Requirement: Vocabulary and bounds
`coroutine::Managesieve` SHALL be the io-free vocabulary of the coroutines, holding `NetRead`, `NetWrite`, `NetConnect` and `NetTlsUpgrade`. Every command coroutine SHALL be an `async fn` taking an `Io` token and the `Handle` of its stream, bounded by `ManagesieveIo` (reads and writes), and the session coroutines by `ManagesieveSessionIo` (plus connect and TLS upgrade), never by a concrete vocabulary, so an application's own vocabulary holding those requests runs them.

### Requirement: Stale lines
The whole logical lines read before a command is written SHALL answer nothing: the exchange SHALL skip them before writing, but for a BYE completion, which the read SHALL take as the completion ending the command. A line not read whole, or one that does not parse, SHALL be left for the read.

#### Scenario: A completion read early
- GIVEN a read bringing a response and, past it, a data line and a NO
- WHEN the next command is written and its OK read
- THEN the command completes on its own OK, and the early lines are gone

### Requirement: Bytes past a response
The bytes past a response SHALL stay unread in the host's buffer for the next exchange on the stream.

### Requirement: Read deadline
`ManagesieveClientStdConnectOptions::read_timeout` SHALL bound every read of the std client, `MANAGESIEVE_READ_TIMEOUT` (60 s) by default, `None` waiting for ever; a read past it SHALL fail the command with the host's `TimedOut`.

### Requirement: Network profile and ALPN
`ManagesieveSessionOpenOptions` SHALL carry the `alpn` protocols offered on the TLS session, implicit or after STARTTLS, and the io-free `profile` the connection opens with. The std client's `connect` SHALL take the ALPN list of its TLS options when the session names none, and SHALL fail with `AlpnConflict` before connecting when both are set and differ.

## MODIFIED Requirements

### Requirement: Coroutine contract
Each command SHALL be an `async fn(io, handle, ..)` returning `Result<Output, Error>`, run by a host through io-free's `Pump`, which answers each request: a read into the host's own buffer, a write, a connect, a TLS upgrade.

### Requirement: Base exchanges
`send::managesieve_response_read` SHALL own the read side alone, for the greeting and the capability response following a TLS upgrade, which arrive unprompted. `send::managesieve_send` SHALL be that read with a write in front of it, and every command SHALL run on it, except the authentication exchange, which reads a line at a time because it answers each challenge before the response is over. Both SHALL return the parsed `ManagesieveResponse`.

### Requirement: Incremental reading
A coroutine reading a response SHALL read each byte once: a logical line arriving over several reads SHALL be searched for its line ending, lexed and copied a single time, and a line already read SHALL be consumed from the host's buffer.

`managesieve_response_read` and the authentication exchange SHALL share one line reader. A response SHALL fail with `ResponseTooLarge` once its bytes, the lines already read included, reach `MAX_RESPONSE` before its completion, without asking a further read; in the authentication exchange the bound applies to the line being read.

### Requirement: Error shape
Each command SHALL declare its own error enum, normalising to `"ManageSieve <COMMAND> failed: <cause>"`, with a `Rejected(ManagesieveCompletion)` variant for a NO or BYE and a `Send` variant wrapping the base exchange, whose `Net` variant carries the host's failure of a network request. RFC wire tokens SHALL keep their exact spelling.

### Requirement: Documented exchanges
Every command module SHALL open with an example driving its coroutine through an io-free `Pump`, compiled as a doctest, since driving that loop correctly is the whole contract.

### Requirement: Injection refusal
The greeting coroutine and the STARTTLS coroutine SHALL fail when the host holds bytes past their response, leaving them unread. Nothing legitimate follows either, and the caller is about to open a TLS session those bytes would be replayed inside.

### Requirement: Credentials in memory
`ManagesieveAuthenticateCommand` SHALL hold its initial response as a `SecretBox<[u8]>`, and the exchange SHALL hold a mechanism payload awaiting its challenge the same way, so that neither prints through `Debug` and both are zeroised when dropped. The bytes handed to the host in a write request are the host's.

### Requirement: Composite session opener
`session::managesieve_session_open` SHALL run `managesieve_session_connect`, opening the transport, then `managesieve_session_start` on the handle it gave: the greeting, the optional STARTTLS upgrade with a second capability read over TLS, and the SASL exchange. A failure after the connection SHALL leave the handle with the host.

### Requirement: STARTTLS
STARTTLS on an implicit-TLS transport (`StartTlsOverTls`) or on a local socket (`StartTlsOverUnix`) SHALL fail before a socket is opened. STARTTLS against a server not advertising it SHALL fail rather than carrying on in the clear. The capabilities read before the upgrade SHALL be discarded and re-read afterwards.

### Requirement: Command surface
`ManagesieveClient` and `ManagesieveClientAsync` SHALL each require one method, `run`, pumping a coroutine future over `Managesieve` against the implementor's transport, and SHALL carry `handle`, the stream the commands run on (`HANDLE` by default), and one default body per command. The two SHALL be emitted from a single list of delegations, so a command added to one cannot be missing from the other. The session opener SHALL NOT be defaulted: it asks to connect, which an implementation wires on its own.

### Requirement: Blocking implementation
`ManagesieveClientStd` SHALL run on pimalaya-stream's `NetHost`, holding the handle of the stream its session opened and a read buffer living as long as that stream. It SHALL be built by `connect` only.

### Requirement: End-to-end connect
`ManagesieveClientStd::connect` SHALL open a whole authenticated session from a URL, running `managesieve_session_open` through its own pump. It SHALL own no protocol decision of its own, and SHALL draw a SCRAM client nonce when the credentials carry an empty one, that being the one thing an I/O-free coroutine cannot do.

It SHALL take the URL as its only required argument and every optional setting in `ManagesieveClientStdConnectOptions` (`tls`, `proxy`, `sasl`, `session`, `read_timeout`), whose default connects directly or through the proxy the environment names, without authenticating. The proxy SHALL tunnel the TCP and TLS transports and SHALL be ignored for a local socket. The crate SHALL pick no TLS provider: the application enables one on pimalaya-stream.

### Requirement: Feature layers
The features SHALL follow the family layering (GUIDELINES.md cargo-006). `client`, on by default, SHALL gate the client side of the protocol: `coroutine`, `send`, `session` and every command module of `rfc5804` but `response`, with the deps only they need (`base64`, `io-free`, `io-sasl` and its client side, `log`, `secrecy`). Without it only the response vocabulary SHALL compile: `rfc5804::response` and the lexer it reads with. `std`, on by default, SHALL gate the client traits and the std-blocking client, imply `client` and `url`, and pull pimalaya-stream with `net` and `rand`, the connect it gates being the only code drawing a SCRAM client nonce. No feature SHALL select a TLS provider.

### Requirement: Dependencies
The vocabulary SHALL depend only on `thiserror`, and the coroutine layer only on `base64`, `io-free`, `io-sasl`, `log`, `secrecy` and `thiserror`. `base64`, `io-free`, `io-sasl`, `log`, `pimalaya-stream`, `rand`, `secrecy` and `url` SHALL be optional and pulled by the features needing them. A TLS implementation SHALL NOT be a direct dependency. Until io-free and pimalaya-stream are released, they SHALL be taken by `[patch.crates-io]` git pins on their `coroutine-v2` branches, which deny.toml allows.

### Requirement: Unit tests per coroutine
Each command module SHALL carry unit tests running the coroutine on the scripted host of src/coroutine/script.rs: a success, a rejection, an EOF, and whatever that command gets wrong on its own. They SHALL pin the exact bytes the command puts on the wire.

### Requirement: Reading cost
tests/drip.rs SHALL feed the readers a response a byte at a time under a counting allocator and assert that the bytes they allocate follow the size of the response rather than the number of reads. The assertion SHALL NOT rest on a clock.

### Requirement: Fuzz targets
The repository SHALL carry a cargo-fuzz package, unpublished and detached from the library's cargo workspace, the framing being hand-written index arithmetic over bytes chosen by a network peer. The nightly toolchain and cargo-fuzz it needs SHALL be exposed as the `fuzz` devShell of the repository flake.

A `parse` target SHALL assert that arbitrary input always yields a response, an incomplete signal or a typed error, never a panic and never a non-terminating loop, and that a response holds together: the bytes consumed within the buffer, no string longer than them, the same response from the same bytes.

A `read` target SHALL deliver the same bytes in arbitrary splits, followed by EOF, through a pump to `managesieve_response_read` and to the authentication exchange. It SHALL assert split invariance, `managesieve_response_read` standing after each read where `ManagesieveResponse::parse` stands on the bytes fed so far, down to the bytes left unread, and a cost bound, the bytes a resume of a reader allocates staying within a constant per byte fed whatever the number of reads. Neither reader SHALL ask for a read after EOF.

## REMOVED Requirements

### Requirement: Standard yield
Gone with the coroutine trait: a coroutine asks the requests of a vocabulary.

### Requirement: State naming
Gone with the hand-written state machines: an `async fn` holds its state in its locals.

### Requirement: Argument hand-off
Gone with the resume argument: a read's bytes reach only the closure that asked for them.

### Requirement: Terminal state
Gone with `ManagesieveAuthenticateError::Completed`: a future is consumed once complete, and io-free's pump panics when resumed past its output, by design of the core.
