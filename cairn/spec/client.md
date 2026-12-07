---
cairn: spec
capability: client
status: current
---

# Client

The `client` feature gates the two traits carrying the command surface (src/client.rs) and their error (src/client/error.rs), `connect` the runtime-free preparation of a connect (src/client/connect.rs), and `std` the std-blocking client implementing the traits (src/client/std.rs), the only place this crate touches a socket. Each item has one public path: no module re-exports another's, and the client module does not re-export `default_alpn` and `default_port`, which `session` holds.

### Requirement: Command surface
`ManagesieveClient` and `ManagesieveClientAsync` SHALL each require one method, `run`, pumping a coroutine future over `Managesieve` against the implementor's transport, and SHALL carry `handle`, the stream the commands run on (`HANDLE` by default), and one default body per command. The two SHALL be emitted from a single list of delegations, so a command added to one cannot be missing from the other. The session opener SHALL NOT be defaulted: it asks to connect, which an implementation wires on its own. The `run` docs SHALL say that the coroutines read with no deadline of their own, a host setting its own.

The commands SHALL be named after their coroutines, Target_Verb (`script_list`, `script_get`, `script_put`, `script_check`, `script_activate`, `script_delete`, `script_rename`), but the protocol verbs (`greeting`, `capability`, `starttls`, `authenticate`, `logout`, `noop`, `unauthenticate`, `have_space`) and the `raw` passthrough. They SHALL borrow their arguments (`&str`, `&[u8]`), but the SASL credentials and options `authenticate` takes.

### Requirement: Send on the async surface only
`ManagesieveClientAsync` SHALL declare `Send` as a supertrait and SHALL declare the future `run` returns as `impl Future<..> + Send`, since a plain `async fn` in a trait cannot promise a `Send` future and every default body would then fail under a spawning runtime. `ManagesieveClient` SHALL carry no such bound, a blocking call returning a value and the bound excluding a thread-affine transport.

### Requirement: Blocking implementation
`ManagesieveClientStd` SHALL run on pimalaya-stream's `NetHost`, holding the handle of the stream its session opened and a read buffer living as long as that stream, and SHALL answer every network request with `NetHost::answer`. It SHALL be built by `connect` only, and SHALL refuse every command once one lost the connection (see "Connection lost").

### Requirement: End-to-end connect
`ManagesieveClientStd::connect` SHALL open a whole authenticated session from a URL, running `managesieve_session_open` through its own pump. It SHALL own no protocol decision of its own: `ManagesieveClientConnectOptions::prepare` SHALL hold every check a runtime shares (the network profile, the ALPN conflict, the URL), SHALL draw a SCRAM client nonce when the credentials carry an empty one, that being the one thing an I/O-free coroutine cannot do, and SHALL return `ManagesieveClientConnect`, the TLS, proxy and timeout of the host and the session coroutine, before any socket, so a runtime only builds its host and pumps. The options and their preparation SHALL need pimalaya-stream's `std` only (its `Tls` and `Proxy`), not its blocking network host, a future async client taking them too.

It SHALL take the URL as its only required argument and every optional setting in `ManagesieveClientConnectOptions` (`tls`, `proxy`, `sasl`, `session`, `read_timeout`), whose default connects directly or through the proxy the environment names, without authenticating. The proxy SHALL tunnel the TCP and TLS transports and SHALL be ignored for a local socket. The crate SHALL pick no TLS provider: the application enables one on pimalaya-stream.

### Requirement: Read deadline
`ManagesieveClientConnectOptions::read_timeout` SHALL bound every read of the std client asking no timeout, as the read timeout of its `NetHost` (`set_read_timeout`), `MANAGESIEVE_READ_TIMEOUT` (60 s) by default, `None` waiting for ever; a read past it SHALL fail the command with the host's `TimedOut` and lose the connection. It SHALL bound as well, as the connect and write timeouts of the client's `NetHost`, the connect (through a proxy or not), the TLS handshake of the connect and of STARTTLS, and each socket write: a server accepting the connection and never answering the ClientHello SHALL fail the connect with `TimedOut`, and a server that stops reading SHALL fail the write with `TimedOut` and lose the connection. The timeout SHALL apply to each socket operation (the TCP connect to each resolved address, each read or write of a proxy or TLS handshake, each write), not to the connect or the command as a whole. The name resolution and the connect of a Unix-domain socket wait for ever, and the docs SHALL say so.

### Requirement: Only the network profile the std client holds
`ManagesieveClientConnectOptions::prepare`, and so `ManagesieveClientStd::connect`, SHALL fail with `ManagesieveClientError::ProfileUnsupported`, naming the profile, when `session.profile` is not `NetProfile(0)`, before opening any socket: its `NetHost` holds the TLS and proxy of its options as profile 0 only. The error SHALL NOT tell a lost connection.

#### Scenario: Profile 3
- GIVEN session options naming `NetProfile(3)`
- WHEN `connect` runs against a listening socket
- THEN it fails with `ProfileUnsupported(NetProfile(3))`, reading `ManageSieve network profile 3 unsupported: the std client connects with profile 0 only`, and the socket accepted no connection

### Requirement: Client error
`ManagesieveClientError` SHALL hold the failure of every command with no failure of its own in one variant, `Command(ManagesieveCommandError)`, and one variant for each coroutine error of its own shape (`Greeting`, `StartTls`, `Authenticate`, `ScriptGet`, `Raw`, `SessionOpen`), each with a `From`, so `run` takes any coroutine of the crate. A variant holding a coroutine error SHALL print that error's message and return its source: the client error adds no level to the chain.

#### Scenario: A command refused through the client
- GIVEN each command with no failure of its own, GETSCRIPT and the CAPABILITY following an AUTHENTICATE, answered ``NO (ACTIVE) "in use"`` through a client
- WHEN its error chain is walked through `source()`
- THEN it reads `ManageSieve <COMMAND> failed: NO (ACTIVE) in use` alone, naming the command sent, and the connection is kept

### Requirement: Connection lost
`ManagesieveClientError::is_connection_lost` SHALL be true for every error after which no command may run on the stream. Those leaving it out of step with the server: a network failure or a read deadline passed, the end of the stream, a line that does not lex or parse, `ResponseTooLarge`, an AUTHENTICATE cancellation not written or whose reply was not read whole (`CancelFailed`), a challenge left unanswered (`InvalidChallenge`), a greeting or a STARTTLS OK carrying more bytes, a failed connect or TLS upgrade, a failure of the implementor's transport, and `ConnectionLost`. And those ending the session: a BYE completion, whichever command or step of the session opening it answered, and an AUTHENTICATE the server accepted while the client refused its final answer (`Unverified`). It SHALL be false for a NO read whole, for a refusal before any write, for an OK ending AUTHENTICATE early (`UnexpectedOk`) and for a mechanism's failure on a challenge, cancelled properly.

Every variant of `ManagesieveClientError`, and of each coroutine error it holds, SHALL be classed by name, with no wildcard over them. The raw passthrough returns a BYE in its response, not in an error: its caller reads the status.

`ManagesieveClientStd` SHALL refuse every command after such an error with `ManagesieveClientError::ConnectionLost`, without writing it, until a new client connects. The client traits SHALL document that an application implementing `run` on its own host does the same, with `is_connection_lost`. `ManagesieveClientAsync` SHALL document as well that a `run` future dropped before it completes leaves the response of its command on the stream: its implementation opens a new stream, or refuses the next command as io-free's `RunGuard` does.

#### Scenario: A response late past the read deadline
- GIVEN a command failing at its read deadline, its response arriving after
- WHEN the next command is asked of the std client
- THEN it fails with `ConnectionLost`, nothing is written, and the late response answers nothing

#### Scenario: A session closed by the server
- GIVEN a command answered with a BYE
- WHEN the next command is asked of the std client
- THEN it fails with `ConnectionLost` and nothing is written

#### Scenario: A server signature that does not verify
- GIVEN a SCRAM exchange failing with `Unverified` on its OK
- WHEN the next command is asked of the std client
- THEN it fails with `ConnectionLost` and nothing is written

### Requirement: Upgrade after STARTTLS
The `starttls` command of the client traits SHALL document the upgrade a caller runs after it: io-free's `tls_upgrade` through `run` under the same handle, then `greeting`, the server sending its capabilities anew over TLS.
