#![no_std]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

//! # io-managesieve
//!
//! I/O-free ManageSieve client coroutines on [io-free](io_free): every
//! network exchange is a plain `async fn` asking its host for reads and
//! writes instead of performing I/O itself, so the caller owns the
//! socket and pumps the coroutine (see the std feature for a ready-made
//! std-blocking host).
//!
//! ManageSieve ([RFC 5804]) is how a user edits the Sieve scripts a
//! sealed mail server runs on their behalf: list them, download one,
//! upload a new one and have the server compile it, then choose which
//! one filters incoming mail. This crate speaks that protocol and
//! nothing else. It parses no Sieve, the server being what compiles a
//! script and reports where it went wrong.
//!
//! ## Features
//!
//! The response vocabulary ([`rfc5804::response`]) is always compiled.
//! `client`, on by default, adds the coroutines, the session, the command
//! modules and the client traits, with base64, io-free, io-sasl, log and
//! secrecy; `scram` and `cram-md5` add their SASL mechanisms to it, and
//! `url` the session's URL reading. `connect` adds the runtime-free part
//! of a connect (the options, the checks, the session to pump), with
//! pimalaya-stream's TLS and proxy types, `rand` and `url`; `std`, on by
//! default, adds to it the blocking client on pimalaya-stream's network
//! host. The crate picks no TLS provider: the application enables one on
//! pimalaya-stream.
//!
//! ## The coroutine contract
//!
//! Every coroutine is an `async fn` taking an [`Io`](io_free::io::Io)
//! token and the handle of the stream it runs on, bounded by the
//! requests it asks ([`coroutine::ManagesieveIo`] for a command,
//! [`coroutine::ManagesieveSessionIo`] for the session), so it runs over
//! [`coroutine::Managesieve`] or over any vocabulary of the application
//! holding those requests. A host runs it with io-free's
//! [`Pump`](io_free::pump::Pump), answering each read into its own read
//! buffer: the bytes a response left unread stay there for the next
//! coroutine on the stream. Each module ships a runnable example of the
//! pump loop, and [`client::std::ManagesieveClientStd`] implements it once
//! over pimalaya-stream.
//!
//! Most coroutines run their wire exchange through
//! [`send::managesieve_send`], which writes the command then reads its
//! response; they only interpret the response. The exceptions are the
//! greeting, which reads a response written unprompted, and the
//! authentication exchange, which reads a line at a time because it has
//! to answer each challenge before the response is over.
//!
//! ## Layout: one folder for one RFC
//!
//! ManageSieve is a single specification, so [`rfc5804`] holds the
//! whole protocol, one module per command: the greeting, CAPABILITY,
//! STARTTLS, AUTHENTICATE, LOGOUT, NOOP, UNAUTHENTICATE, HAVESPACE,
//! LISTSCRIPTS, GETSCRIPT, PUTSCRIPT, CHECKSCRIPT, SETACTIVE,
//! DELETESCRIPT, RENAMESCRIPT and a raw passthrough. Two modules there
//! carry what the commands share:
//! [`rfc5804::response`] the framing every answer arrives in, and
//! [`rfc5804::capability`] the set a server advertises.
//!
//! Code spanning the commands lives at the crate root: [`coroutine`]
//! defines the vocabulary and the bounds the coroutines ask, [`send`]
//! the command exchange, [`session`] the session-opening coroutines,
//! the private utils module the ACAP-style lexer and quoting the
//! protocol borrows, and [`client`] the client traits, their error, the
//! runtime-free connect preparation (connect feature) and the optional
//! std-blocking client (std feature), exposing one method per command
//! plus an end-to-end connect covering transport, STARTTLS and SASL.
//!
//! ## One coroutine for every mechanism
//!
//! [`rfc5804::authenticate`] frames every SASL mechanism io-sasl
//! computes, where io-imap and io-smtp carry a module per mechanism.
//! Those two frame each one differently; ManageSieve frames them all
//! the same way, a mechanism name and a base64 string each way, so the
//! mechanism is a value here rather than a module. Server-first
//! mechanisms come free of that, CRAM-MD5 being the one that needs it.
//! The two Kerberos relays are refused by name, their exchange needing
//! a request vocabulary this crate does not have.
//!
//! ## Opening a session
//!
//! [`session`] provides [`session::managesieve_session_open`], the
//! coroutine covering everything between an address and an
//! authenticated session: the connection, the greeting, the optional
//! STARTTLS upgrade with a second capability read over TLS, and the SASL
//! exchange. It asks transport requests (connect this socket, upgrade
//! that one) alongside the usual reads and writes, so a host on any
//! runtime answers them with its own sockets and inherits the ordering.
//!
//! By default the session refuses to send a password or a bearer token
//! over a cleartext connection, which is the configuration RFC 5804
//! section 5 asks implementations to carry.
//!
//! ## Conventions
//!
//! The crate is unconditionally no_std; alloc is always required, std
//! only under the std feature. Public items carry the bare
//! Managesieve domain prefix (the protocol is not versioned, its
//! VERSION capability naming the specification rather than a wire
//! format). Coroutine errors normalise to the shape "ManageSieve
//! COMMAND failed: cause", and RFC wire tokens (mechanism names,
//! capability names, response codes) keep their exact spelling. A
//! command with no failure of its own fails with
//! [`send::ManagesieveCommandError`], which names it; the others
//! declare their own error, holding that one when they run on the same
//! exchange.
//!
//! [RFC 5804]: https://www.rfc-editor.org/rfc/rfc5804

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod client;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod coroutine;
pub mod rfc5804;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod send;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod session;
pub(crate) mod utils;
