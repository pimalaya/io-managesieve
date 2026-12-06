---
cairn: delta
change: family-alignment
---

## ADDED Requirements

### Requirement: Only the network profile the std client holds
`ManagesieveClientStd::connect` SHALL fail with `ManagesieveClientError::ProfileUnsupported`, naming the profile, when `session.profile` is not `NetProfile(0)`, before opening any socket: its `NetHost` holds the TLS and proxy of its options as profile 0 only. The error SHALL NOT tell a lost connection.

#### Scenario: Profile 3
- GIVEN session options naming `NetProfile(3)`
- WHEN `connect` runs against a listening socket
- THEN it fails with `ProfileUnsupported(NetProfile(3))`, reading `ManageSieve network profile 3 unsupported: the std client connects with profile 0 only`, and the socket accepted no connection

### Requirement: The scripted host
The scripted host of src/coroutine/script.rs SHALL take the shape io-imap's and io-smtp's take: the steps `Write`, `Read`, `ReadForever`, `Connect`, `ConnectWith`, `TlsUpgrade` and `Fail`; `script` returning the output of a coroutine, `run` returning it with the bytes left unread, and `Scripted`, running coroutines one after the other over one read buffer, which a test implements the client traits on. A canned read larger than the free space of the buffer SHALL be handed over in as many reads as it takes.

## MODIFIED Requirements

### Requirement: Command surface
`ManagesieveClient` and `ManagesieveClientAsync` SHALL each require one method, `run`, pumping a coroutine future over `Managesieve` against the implementor's transport, and SHALL carry `handle`, the stream the commands run on (`HANDLE` by default), and one default body per command. The two SHALL be emitted from a single list of delegations, so a command added to one cannot be missing from the other. The session opener SHALL NOT be defaulted: it asks to connect, which an implementation wires on its own. The `run` docs SHALL say that the coroutines read with no deadline of their own, a host setting its own.

The commands SHALL be named after their coroutines, Target_Verb (`script_list`, `script_get`, `script_put`, `script_check`, `script_activate`, `script_delete`, `script_rename`), but the protocol verbs (`greeting`, `capability`, `starttls`, `authenticate`, `logout`, `noop`, `unauthenticate`, `have_space`) and the `raw` passthrough. They SHALL borrow their arguments (`&str`, `&[u8]`), but the SASL credentials and options `authenticate` takes.

### Requirement: Blocking implementation
`ManagesieveClientStd` SHALL run on pimalaya-stream's `NetHost`, holding the handle of the stream its session opened and a read buffer living as long as that stream, and SHALL answer every network request with `NetHost::answer`. It SHALL be built by `connect` only, and SHALL refuse every command once one lost the connection (see "Connection lost").

### Requirement: Read deadline
`ManagesieveClientStdConnectOptions::read_timeout` SHALL bound every read of the std client asking no timeout, as the read timeout of its `NetHost` (`set_read_timeout`), `MANAGESIEVE_READ_TIMEOUT` (60 s) by default, `None` waiting for ever; a read past it SHALL fail the command with the host's `TimedOut` and lose the connection. It SHALL bound as well, as the connect and write timeouts of the client's `NetHost`, the connect (through a proxy or not), the TLS handshake of the connect and of STARTTLS, and each socket write: a server accepting the connection and never answering the ClientHello SHALL fail the connect with `TimedOut`, and a server that stops reading SHALL fail the write with `TimedOut` and lose the connection. The timeout SHALL apply to each socket operation (the TCP connect to each resolved address, each read or write of a proxy or TLS handshake, each write), not to the connect or the command as a whole. The name resolution and the connect of a Unix-domain socket wait for ever, and the docs SHALL say so.

### Requirement: Feature layers
The features SHALL follow the family layering (GUIDELINES.md cargo-006). `client`, on by default, SHALL gate the client side of the protocol: `coroutine`, `send`, `session`, every command module of `rfc5804` but `response`, and the client traits of `client` with their error, `IO` and `HANDLE`, with the deps only they need (`base64`, `io-free`, `io-sasl` and its client side, `log`, `secrecy`). Without it only the response vocabulary SHALL compile: `rfc5804::response` and the lexer it reads with. `std`, on by default, SHALL gate the std-blocking client, its options and its connect, imply `client` and `url`, and pull pimalaya-stream with `net` and `rand`, the connect it gates being the only code drawing a SCRAM client nonce. No feature SHALL select a TLS provider.

### Requirement: Vocabulary and bounds
`coroutine::Managesieve` SHALL be the io-free vocabulary of the coroutines, embedding io-free's network group (`Net(group io_free::net_group)`: `NetRead`, `NetWrite`, `NetConnect`, `NetTlsUpgrade` and `NetClose`), which pimalaya-stream's `NetHost::answer` answers whole. Every command coroutine SHALL be an `async fn` taking an `Io` token and the `Handle` of its stream, bounded by `ManagesieveIo` (reads and writes), and the session coroutines by `ManagesieveSessionIo` (plus connect and TLS upgrade), never by a concrete vocabulary, so an application's own vocabulary holding those requests runs them.

## REMOVED Requirements
