---
cairn: spec
capability: client
status: current
---

# Client

The `std` feature gates a std-blocking client and the two traits carrying its command surface. It is the only place this crate touches a socket.

### Requirement: Command surface
`ManagesieveClient` and `ManagesieveClientAsync` SHALL each require one method, `run`, pumping a coroutine future over `Managesieve` against the implementor's transport, and SHALL carry `handle`, the stream the commands run on (`HANDLE` by default), and one default body per command. The two SHALL be emitted from a single list of delegations, so a command added to one cannot be missing from the other. The session opener SHALL NOT be defaulted: it asks to connect, which an implementation wires on its own.

### Requirement: Send on the async surface only
`ManagesieveClientAsync` SHALL declare `Send` as a supertrait and SHALL declare the future `run` returns as `impl Future<..> + Send`, since a plain `async fn` in a trait cannot promise a `Send` future and every default body would then fail under a spawning runtime. `ManagesieveClient` SHALL carry no such bound, a blocking call returning a value and the bound excluding a thread-affine transport.

### Requirement: Blocking implementation
`ManagesieveClientStd` SHALL run on pimalaya-stream's `NetHost`, holding the handle of the stream its session opened and a read buffer living as long as that stream. It SHALL be built by `connect` only, and SHALL refuse every command once one lost the connection (see "Connection lost").

### Requirement: End-to-end connect
`ManagesieveClientStd::connect` SHALL open a whole authenticated session from a URL, running `managesieve_session_open` through its own pump. It SHALL own no protocol decision of its own, and SHALL draw a SCRAM client nonce when the credentials carry an empty one, that being the one thing an I/O-free coroutine cannot do.

It SHALL take the URL as its only required argument and every optional setting in `ManagesieveClientStdConnectOptions` (`tls`, `proxy`, `sasl`, `session`, `read_timeout`), whose default connects directly or through the proxy the environment names, without authenticating. The proxy SHALL tunnel the TCP and TLS transports and SHALL be ignored for a local socket. The crate SHALL pick no TLS provider: the application enables one on pimalaya-stream.

### Requirement: Read deadline
`ManagesieveClientStdConnectOptions::read_timeout` SHALL bound every read of the std client, `MANAGESIEVE_READ_TIMEOUT` (60 s) by default, `None` waiting for ever; a read past it SHALL fail the command with the host's `TimedOut` and lose the connection. It SHALL bound as well, as the connect and write timeouts of the client's `NetHost`, the connect (through a proxy or not), the TLS handshake of the connect and of STARTTLS, and each socket write: a server accepting the connection and never answering the ClientHello SHALL fail the connect with `TimedOut`, and a server that stops reading SHALL fail the write with `TimedOut` and lose the connection. The timeout SHALL apply to each socket operation (the TCP connect to each resolved address, each read or write of a proxy or TLS handshake, each write), not to the connect or the command as a whole. The name resolution and the connect of a Unix-domain socket wait for ever, and the docs SHALL say so.

### Requirement: Connection lost
`ManagesieveClientError::is_connection_lost` SHALL be true for every error leaving the stream out of step with the server: a network failure or a read deadline passed, the end of the stream, a line that does not lex or parse, `ResponseTooLarge`, an AUTHENTICATE cancellation not written or whose reply was not read whole (`CancelFailed`), a challenge left unanswered (`InvalidChallenge`), a greeting or a STARTTLS OK carrying more bytes, a failed connect or TLS upgrade, a failure of the implementor's transport, and `ConnectionLost`. It SHALL be false for a NO or a BYE completion read whole, and for a refusal before any write.

`ManagesieveClientStd` SHALL refuse every command after such an error with `ManagesieveClientError::ConnectionLost`, without writing it, until a new client connects. The client traits SHALL document that an application implementing `run` on its own host does the same, with `is_connection_lost`.

#### Scenario: A response late past the read deadline
- GIVEN a command failing at its read deadline, its response arriving after
- WHEN the next command is asked of the std client
- THEN it fails with `ConnectionLost`, nothing is written, and the late response answers nothing

### Requirement: Upgrade after STARTTLS
The `starttls` command of the client traits SHALL document the upgrade a caller runs after it: io-free's `tls_upgrade` through `run` under the same handle, then `greeting`, the server sending its capabilities anew over TLS.
