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
`ManagesieveClientStd` SHALL run on pimalaya-stream's `NetHost`, holding the handle of the stream its session opened and a read buffer living as long as that stream. It SHALL be built by `connect` only.

### Requirement: End-to-end connect
`ManagesieveClientStd::connect` SHALL open a whole authenticated session from a URL, running `managesieve_session_open` through its own pump. It SHALL own no protocol decision of its own, and SHALL draw a SCRAM client nonce when the credentials carry an empty one, that being the one thing an I/O-free coroutine cannot do.

It SHALL take the URL as its only required argument and every optional setting in `ManagesieveClientStdConnectOptions` (`tls`, `proxy`, `sasl`, `session`, `read_timeout`), whose default connects directly or through the proxy the environment names, without authenticating. The proxy SHALL tunnel the TCP and TLS transports and SHALL be ignored for a local socket. The crate SHALL pick no TLS provider: the application enables one on pimalaya-stream.

### Requirement: Read deadline
`ManagesieveClientStdConnectOptions::read_timeout` SHALL bound every read of the std client, `MANAGESIEVE_READ_TIMEOUT` (60 s) by default, `None` waiting for ever; a read past it SHALL fail the command with the host's `TimedOut`.
