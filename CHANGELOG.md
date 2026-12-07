# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Raised the minimum supported Rust version to 1.92, the single MSRV of the Pimalaya io-* family.
- **BREAKING**: Ported the client onto [io-free](https://github.com/pimalaya/io-free).

  Every coroutine is now an `async fn(io, handle, ...)` asking network requests of a vocabulary a host answers, in place of `ManagesieveCoroutine::resume(Option<&[u8]>)` with the `WantsRead` and `WantsWrite` yields. `ManagesieveFooBar::new(..)` becomes `managesieve_foo_bar(io, handle, ..)` (`ManagesieveScriptGet` is `managesieve_script_get`, `ManagesieveStartTls` is `managesieve_start_tls`, `ManagesieveAuthenticate` is `managesieve_authenticate`, and so on); commands, options and outputs keep their names, and so do the errors but those of the eleven commands with no failure of their own (`ManagesieveCommandError`, below). `coroutine::Managesieve` is the vocabulary of the commands, `ManagesieveIo` and `ManagesieveSessionIo` the bounds a host's own vocabulary meets. `ManagesieveCoroutine`, `ManagesieveCoroutineState`, the 0.6.0 `ManagesieveYield` enum and the `managesieve_try!` macro are gone.

- **BREAKING**: Embedded io-free's whole network group in `coroutine::Managesieve` (`Net(group io_free::net_group)`).

  The vocabulary's requests are `ManagesieveYield::Net(NetYield::Read(..))` and so on, `ManagesieveOutput` likewise (`ManagesieveOutput::Net(NetOutput::Write(..))`), and it asks `NetClose` too, so a host's match answers `NetYield::Close`. A host on pimalaya-stream answers the whole group with `NetHost::answer(ask, answer)` in one arm. A vocabulary holding a group has no generated `ManagesieveYield::forward` nor `Relay` impl: a layer writes `ManagesieveYield::Net(ask) => ask.forward(io, answer)`, its own vocabulary yielding `NetClose` as well.

- **BREAKING**: Replaced `send::ManagesieveCommandSend` and `ManagesieveResponseRead` with `send::managesieve_send` and `managesieve_response_read`, returning the `ManagesieveResponse` itself.

  `ManagesieveResponseReadOk` and its `trailing` bytes are gone. Responses are framed in the host's read buffer: the bytes past a response stay there for the next exchange, and the whole lines read before a command is written answer nothing and are skipped, but for a BYE, which ends the command without writing it. A response longer than `MAX_RESPONSE` bytes fails with `ResponseTooLarge` however the reads split it: at once when its bytes reach the bound unended, where it failed one byte later, and when its completion ends past the bound.

- **BREAKING**: Added `Net`, the host's failure of a network request, to `ManagesieveCommandSendError`, and dropped `Eq` and `PartialEq` from it and the command errors, `NetError` having neither.

- **BREAKING**: Removed `ManagesieveAuthenticateError::Completed`: a coroutine is a future, consumed once complete.

- **BREAKING**: Replaced `ManagesieveSessionOpen` and `ManagesieveSessionOpenYield` with `session::managesieve_session_open`, running `managesieve_session_connect` then `managesieve_session_start` on the handle it gave.

  `ManagesieveSessionOpenOptions` gains `alpn` and `profile`, STARTTLS over a local socket fails with `StartTlsOverUnix` (it was `StartTlsOverTls`), and a host failure is `ManagesieveSessionOpenError::Net`.

- **BREAKING**: Moved the std client onto pimalaya-stream's `NetHost`, built by `ManagesieveClientStd::connect` only.

  `ManagesieveClientStd::new(stream)`, `set_stream`, the public `stream` field and the `ManagesieveStream` trait are gone. `ManagesieveClient::run` and `ManagesieveClientAsync::run` take the coroutine future, the commands running on `handle()`, `client::HANDLE` by default. The `run` docs of both traits say the coroutines read with no deadline of their own, a host setting its own.

- **BREAKING**: Removed the `rustls-ring`, `rustls-aws`, `native-tls` and `vendored` features, the `anyhow` dependency and `ManagesieveClientError::Tls` and `Io`.

  An application picks its TLS provider on pimalaya-stream. `std` now pulls `url`, pimalaya-stream with `net` and `rand`, and joins the defaults (`["client", "scram", "std"]`). Without a provider, a TLS connect or upgrade fails at run time.

- **BREAKING**: Moved the `client` module, with `ManagesieveClient`, `ManagesieveClientAsync`, `ManagesieveClientError`, `IO`, `HANDLE`, `default_alpn` and `default_port`, under the `client` feature, without std.

  An application implementing the traits on its own host builds with `default-features = false, features = ["client"]`. `ManagesieveClientStd` stays under `std`, `ManagesieveClientConnectOptions` and `MANAGESIEVE_READ_TIMEOUT` under `connect`.

- **BREAKING**: Renamed the client traits' script commands after their coroutines, and made every command borrow its arguments.

  `list_scripts` is `script_list`, `get_script` `script_get`, `put_script` `script_put`, `check_script` `script_check`, `activate_script` `script_activate`, `delete_script` `script_delete` and `rename_script` `script_rename`. The commands take `noop(Option<&str>)`, `have_space(&str, u32)`, `script_get(&str)`, `script_put(&str, &[u8])`, `script_check(&[u8])`, `script_activate(Option<&str>)`, `script_delete(&str)`, `script_rename(&str, &str)` and `raw(&[u8])`; a caller passing `String::from("main")` or `script.to_vec()` passes `"main"` or `&script`.

- **BREAKING**: Narrowed `UrlMissingHost` and `UrlUnsupportedScheme` of `session::ManagesieveSessionOpenError` to the scheme, host and port of the URL, as io-imap's are.

  They are the errors of `ManagesieveSessionTransport::from_url`, and held and printed the whole URL, its userinfo, password included.

- **BREAKING**: Replaced the error enums of the eleven commands with no failure of their own with `send::ManagesieveCommandError`.

  `ManagesieveCapabilityGetError`, `ManagesieveLogoutError`, `ManagesieveNoopError`, `ManagesieveUnauthenticateError`, `ManagesieveHaveSpaceError`, `ManagesieveScriptListError`, `ManagesieveScriptPutError`, `ManagesieveScriptCheckError`, `ManagesieveScriptActivateError`, `ManagesieveScriptDeleteError` and `ManagesieveScriptRenameError` are gone. Their coroutines fail with `ManagesieveCommandError { command, failure }`, `command` naming the command in the message and `failure` being `ManagesieveCommandFailure::Rejected(completion)` or `Send(err)`. The messages and their sources are the same.

- **BREAKING**: Replaced the eleven variants `ManagesieveClientError` held for those commands with `ManagesieveClientError::Command(ManagesieveCommandError)`.

  `Capability`, `Logout`, `Noop`, `Unauthenticate`, `HaveSpace`, `ScriptList`, `ScriptPut`, `ScriptCheck`, `ScriptActivate`, `ScriptDelete` and `ScriptRename` are gone: `ManagesieveClientError::Noop(ManagesieveNoopError::Rejected(completion))` is matched as `ManagesieveClientError::Command(err)`, its completion read with `err.rejection()` or from `err.failure`.

- **BREAKING**: Replaced `Rejected` and `Send` of `ManagesieveScriptGetError` with `Command(ManagesieveCommandError)`.

- **BREAKING**: Changed `ManagesieveAuthenticateError::Capability` to hold a `ManagesieveCommandError`.

- Wrote every error by hand, dropping the `thiserror` dependency, and made each message say its own level once.

  A wrapped error is returned by `source()` and no longer repeated in the message: `ManageSieve NOOP failed` no longer ends with its cause, `ManagesieveCommandSendError::Net` reads `ManageSieve command failed`, `ManagesieveSessionOpenError::Net` `ManageSieve session failed`, and `CancelFailed` names the mechanism's failure without its cause. An application prints the whole chain by walking `source()`.

- **BREAKING**: Renamed `ManagesieveClientStdConnectOptions` to `ManagesieveClientConnectOptions`: it holds pimalaya-stream's `Tls` and `Proxy`, no blocking runtime.

- **BREAKING**: Split the `client` module by concern, each item keeping one path.

  `ManagesieveClientError` moved to `client::error`, `ManagesieveClientStd` to `client::std`, `ManagesieveClientConnectOptions` and `MANAGESIEVE_READ_TIMEOUT` to `client::connect`; the traits, `IO` and `HANDLE` stay in `client`. The re-exports `client::default_alpn` and `client::default_port` are gone (use `session::default_alpn` and `session::default_port`), and so are `ManagesieveClientStd::default_alpn` and `ManagesieveClientStd::default_port`.

### Added

- Added the `connect` feature and `ManagesieveClientConnectOptions::prepare`, the part of a connect no runtime changes: it checks the network profile, the ALPN and the URL, draws the SCRAM nonce, and returns `ManagesieveClientConnect`, the settings of the host and the session coroutine to pump. It needs pimalaya-stream's `std`, not its `net`; `std` implies it.

- **BREAKING**: Added `ManagesieveClientConnectOptions::read_timeout`, 60 s by default (`client::connect::MANAGESIEVE_READ_TIMEOUT`).

  A read waiting on a silent server fails rather than blocking. It bounds the connect, through a proxy or not, the TLS handshake of the connect and of STARTTLS, and each write to a server that stops reading as well, as the read, connect and write timeouts of pimalaya-stream's `NetHost`, each socket operation having the whole timeout; the name resolution and a Unix-domain connect wait for ever. A caller building the options as a struct literal adds the field or `..Default::default()`.

- **BREAKING**: Added `ManagesieveClientError::is_connection_lost` and `ManagesieveClientError::ConnectionLost`.

  ManageSieve has no tags, so a command failing after its write (a network failure or a read deadline passed, the end of the stream, a line that does not parse, a response too large, an AUTHENTICATE cancellation not read whole) leaves the rest of its response to answer the next command: `ManagesieveClientStd` then refuses every command with `ConnectionLost` until a new client connects. An application implementing `ManagesieveClient::run` on its own host does the same with `is_connection_lost`.

- **BREAKING**: Added `ManagesieveClientError::ProfileUnsupported(NetProfile)`: `ManagesieveClientStd::connect` refuses session options naming a network profile other than 0 before opening any socket, its host holding the TLS and proxy of its options as profile 0 only.

- **BREAKING**: Added `ManagesieveClientError::AlpnConflict`, when the ALPN protocols of the TLS options and of the session options differ; the session asks those of the TLS options when it names none.

- **BREAKING**: Added `ManagesieveAuthenticateError::CancelFailed`, carrying the mechanism's failure and why the cancellation failed, when the `"*"` was not written or its reply not read whole; such an exchange returned the mechanism's error alone.

- **BREAKING**: Added `ManagesieveAuthenticateError::Unverified`, carrying the failure of the client on the OK ending the exchange: a final SASL response that is not base64, or that the mechanism refuses; such an exchange returned that failure alone.

### Fixed

- Stopped tracing the script a PUTSCRIPT or CHECKSCRIPT carries: `managesieve_send` traces the first line of a command and counts the bytes after it.

- Made AUTHENTICATE skip the whole lines read before each client response, the `"*"` cancelling the exchange included, as it does before the command.

  A completion buffered with a challenge no longer ends the exchange before the client answered it. A BYE among them ends the exchange without writing.

- Made a mechanism speaking second, CRAM-MD5, refuse an OK sent before its challenge with `ManagesieveAuthenticateError::UnexpectedOk`, where it completed having proven nothing.

- Made a mechanism failing on the OK ending AUTHENTICATE lose the connection.

  A SCRAM server signature that does not verify, or a final SASL response that is not base64, fails with `ManagesieveAuthenticateError::Unverified`: `is_connection_lost` is true and `ManagesieveClientStd` refuses every later command, where it ran them on a session the client had not verified.

- Made a BYE completion lose the connection, whichever command it answers.

  `is_connection_lost` is true for the error carrying it and `ManagesieveClientStd` refuses every later command with `ConnectionLost`, where the next one failed on the end of the stream. The raw passthrough still returns a BYE in its response.

## [0.6.0] - 2026-11-21

### Changed

- **BREAKING**: Renamed the `client` feature, which gated the blocking client and std, to `std`.

  A consumer naming it moves to the new name:

  ```toml
  # before
  io-managesieve = { version = "0.5", default-features = false, features = ["client"] }
  # after
  io-managesieve = { version = "0.6", default-features = false, features = ["std"] }
  ```

- **BREAKING**: Changed the `client` feature to gate the coroutines (`coroutine`, `send`, `session` and every command module of `rfc5804` but `response`) and the base64, io-sasl, log and secrecy dependencies. `scram` and `cram-md5` now imply it.

  It is on by default and implied by `std` and the TLS features. A consumer turning default features off to drive the coroutines itself adds it:

  ```toml
  # before
  io-managesieve = { version = "0.5", default-features = false }
  # after
  io-managesieve = { version = "0.6", default-features = false, features = ["client"] }
  ```

  The response vocabulary (`rfc5804::response`) stays compiled without it.

- Changed `vendored` to forward to the weak pimalaya-stream dependency, so it no longer pulls pimalaya-stream into a build without a TLS feature.

## [0.5.0] - 2026-11-19

### Changed

- **BREAKING**: Changed the io-sasl dependency to 0.3.

## [0.4.0] - 2026-11-13

### Changed

- **BREAKING**: Changed the pimalaya-stream dependency to 0.4.

  Its `tls::Tls` moved the trusted certificate from `cert` to `server`, and gained `client`, the certificate presented when the server asks for one (mutual TLS).

## [0.3.0] - 2026-11-13

### Added

- Added the `parse` and `read` fuzz targets, run from the `fuzz` devShell.

- Added `ManagesieveAuthenticateError::Completed`, what `ManagesieveAuthenticate` answers when resumed after it completed.

  **BREAKING** for a match naming every variant.

- Added the `scram` field to `ManagesieveAuthenticateOptions` and `ManagesieveSessionOpenOptions`, behind the `scram` feature.

  An io-sasl `SaslScramOptions` bounding the iteration count a SCRAM server may announce, 4096 to five million by default. **BREAKING** for a literal naming every field.

### Changed

- **BREAKING**: Changed the io-sasl dependency to 0.2.

  SCRAM refuses an iteration count outside its bounds and a client nonce shorter than 18 bytes, and PLAIN and SCRAM prepare their credentials in every build.

- Changed the minimum Rust version to 1.89, io-sasl's.

- Changed the `scram` feature to pull no randomness: `rand` now comes with the TLS features, whose connect is the only code drawing a nonce.

  A build of the coroutines with `scram` alone no longer depends on `rand` and its `std` feature.

### Fixed

- Fixed `ManagesieveAuthenticate` panicking when resumed after it completed with an error.

- Fixed `ManagesieveSessionTransport::from_url` keeping the brackets around an IPv6 host.

  `sieve://[2001:db8::25]` now asks for a connection to `2001:db8::25`.

### Security

- Fixed `send::ManagesieveResponseRead` and `rfc5804::authenticate::ManagesieveAuthenticate` reading a response again from its first byte at each read.

  Each byte is searched, lexed and copied once, so a response costs what its size costs however a server splits it over the reads.

- Fixed `ManagesieveAuthenticateCommand` showing its initial response through `Debug`.

  **BREAKING**: `initial_response` is an `Option<SecretBox<[u8]>>`, redacted when printed and zeroised when dropped, and the command no longer derives `Eq` and `PartialEq`.

## [0.2.0] - 2026-09-29

### Added

- Added `ManagesieveClientStdConnectOptions`, whose `proxy` field tunnels the connection through a SOCKS5 or HTTP proxy.

### Changed

- **BREAKING**: `ManagesieveClientStd::connect` takes `(url, opts)`, the TLS configuration, the SASL mechanism and the session options moving into `ManagesieveClientStdConnectOptions`.

## [0.1.0] - 2026-08-25

### Added

- Added the `ManagesieveCoroutine` trait, the I/O-free contract every exchange implements.

  A `resume(Option<&[u8]>)` method returning `ManagesieveCoroutineState<Yield, Return>`, where the standard `ManagesieveYield` is either `WantsRead` or `WantsWrite(Vec<u8>)`. The caller owns the socket and pumps the coroutine, so the same state machines run under a blocking, an async or an in-memory driver.

- Added the response framing of RFC 5804, parsed once for every command.

  A logical line spans as many physical ones as it has literals, a `{n}` marker making the CRLF that follows content rather than a line ending. `ManagesieveResponse::parse` answers `None` while a response is incomplete and returns it with the bytes it consumed once it is, since finding the end and reading the tokens are the same walk over the literals.

- Added `ManagesieveResponseCode`, modelling the eleven codes RFC 5804 section 1.3 defines.

  A missing script, a taken name, a quota and a compilation warning each arrive as themselves rather than as text to grep. An unmodelled code keeps its name, and an unknown `QUOTA` detail folds back onto `QUOTA`, as clients are asked to do.

- Added a coroutine for every command the specification defines: the capability greeting, `CAPABILITY`, `STARTTLS`, `AUTHENTICATE`, `LOGOUT`, `NOOP`, `UNAUTHENTICATE`, `HAVESPACE`, `LISTSCRIPTS`, `GETSCRIPT`, `PUTSCRIPT`, `CHECKSCRIPT`, `SETACTIVE`, `DELETESCRIPT` and `RENAMESCRIPT`, plus a raw passthrough for whatever a later extension adds.

- Added `ManagesieveAuthenticate`, one coroutine framing every SASL mechanism io-sasl computes.

  RFC 5804 wraps them all identically, a mechanism name and a base64 string each way, so the mechanism is a value rather than a module: ANONYMOUS, EXTERNAL, LOGIN, PLAIN, OAUTHBEARER, XOAUTH2 and the three SCRAM profiles, with CRAM-MD5 behind its own feature. A server-first mechanism needs no special case, and the two Kerberos relays are refused by name rather than silently skipped.

  A mechanism refusing what the server said cancels the exchange with the `"*"` string of RFC 5804 section 2.1 and reads the reply, so the caller keeps a session it can use rather than a stream out of step with its server.

- Added `ManagesieveSessionOpen`, the composite coroutine covering everything between an address and an authenticated session.

  Transport selection, the greeting, the optional STARTTLS upgrade with a second capability read over TLS, and the SASL exchange. It yields transport requests alongside reads and writes, so a caller on any runtime answers them with its own sockets and inherits the ordering.

- Added the refusal to send a replayable credential over a cleartext connection.

  PLAIN, LOGIN, OAUTHBEARER and XOAUTH2 hand a passive observer something it can reuse, and RFC 5804 section 5 asks implementations to carry a configuration where such mechanisms cannot run without an encryption layer. That configuration is the default here; `allow_cleartext_auth` opts out for a link the caller trusts.

- Added the refusal of bytes arriving past the greeting or past the `STARTTLS` reply.

  Nothing legitimate follows either, and a client is about to open a TLS session those bytes would be replayed inside, so the coroutine fails rather than handing them back for a caller to check or forget.

- Added the std client behind the `client` feature.

  `ManagesieveClient` and `ManagesieveClientAsync` carry one method per coroutine over a single `run`, and `ManagesieveClientStd` implements the blocking one over any `Read + Write` stream. With a TLS feature enabled, `connect` opens a whole authenticated session from a URL, answering the session coroutine's transport requests with a pimalaya-stream `Stream`.

[unreleased]: https://github.com/pimalaya/io-managesieve/compare/v0.6.0..HEAD
[0.6.0]: https://github.com/pimalaya/io-managesieve/compare/v0.5.0..v0.6.0
[0.5.0]: https://github.com/pimalaya/io-managesieve/compare/v0.4.0..v0.5.0
[0.4.0]: https://github.com/pimalaya/io-managesieve/compare/v0.3.0..v0.4.0
[0.3.0]: https://github.com/pimalaya/io-managesieve/compare/v0.2.0..v0.3.0
[0.2.0]: https://github.com/pimalaya/io-managesieve/compare/v0.1.0..v0.2.0
[0.1.0]: https://github.com/pimalaya/io-managesieve/compare/root..v0.1.0
