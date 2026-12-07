//! # ManageSieve client surfaces
//!
//! Two traits and one implementation of them. [`ManagesieveClient`] and
//! [`ManagesieveClientAsync`] carry the command surface (`client`
//! feature): implement one `run` method that pumps a coroutine against
//! your transport, and inherit every command. [`ManagesieveClientStd`]
//! (`std` feature) is the opinionated blocking implementation, answering
//! every request with pimalaya-stream's [`NetHost`] on the stream its
//! session opened.
//!
//! ManageSieve keeps no session context worth caching here: the
//! capabilities are returned by [`greeting`], [`capability`] and
//! [`authenticate`] and consumed by the caller, and every other
//! coroutine is stateless.
//!
//! [`connect`] produces a ready-to-use authenticated client end-to-end,
//! its host opening the stream itself. It owns no protocol logic of its
//! own: the ordering, the scheme table and the cleartext-credential
//! policy all live in [`managesieve_session_open`], and the client only
//! answers its transport, read and write requests with the host.
//!
//! The crate picks no TLS provider: the application enables one on
//! pimalaya-stream (`rustls-ring`, `rustls-aws` or `native-tls`), and
//! feature unification hands it to the host. Without one, a TLS connect
//! or upgrade fails.
//!
//! ## STARTTLS by hand
//!
//! A client connected in cleartext upgrades with [`starttls`], then runs
//! io-free's `tls_upgrade` through `run` under the same handle, then
//! reads the capabilities again with [`greeting`], since a server sends
//! them anew over TLS. [`connect`] does all of it when its session
//! options ask for STARTTLS.
//!
//! ```rust,no_run
//! use io_managesieve::{
//!     client::{IO, ManagesieveClient, ManagesieveClientError},
//!     rfc5804::capability::ManagesieveCapabilities,
//!     session::ManagesieveSessionOpenError,
//! };
//!
//! fn upgrade(
//!     client: &mut impl ManagesieveClient,
//!     host: &str,
//! ) -> Result<ManagesieveCapabilities, ManagesieveClientError> {
//!     client.starttls()?;
//!
//!     let handle = client.handle();
//!     let host = String::from(host);
//!
//!     client.run(async move {
//!         let upgrade = IO.tls_upgrade(handle, host, Vec::new()).await;
//!         upgrade.map_err(ManagesieveSessionOpenError::from)
//!     })?;
//!
//!     client.greeting()
//! }
//! ```
//!
//! [`NetHost`]: pimalaya_stream::net::NetHost
//! [`connect`]: ManagesieveClientStd::connect
//! [`greeting`]: ManagesieveClient::greeting
//! [`starttls`]: ManagesieveClient::starttls
//! [`capability`]: ManagesieveClient::capability
//! [`authenticate`]: ManagesieveClient::authenticate
//! [`managesieve_session_open`]: crate::session::managesieve_session_open

#[cfg(feature = "std")]
mod connect;

use core::{error::Error, fmt, future::Future};
#[cfg(feature = "std")]
use core::{
    pin::{Pin, pin},
    time::Duration,
};

use alloc::{boxed::Box, string::String, vec::Vec};

#[cfg(feature = "std")]
use io_free::{
    buffer::ReadBuffer,
    pump::{Pump, PumpState},
};
use io_free::{
    io::Io,
    net::{Handle, NetError, NetProfile},
};
use io_sasl::mechanism::Sasl;
#[cfg(feature = "std")]
use pimalaya_stream::net::NetHost;

#[cfg(feature = "std")]
use crate::send::MAX_RESPONSE;
use crate::{
    coroutine::*,
    rfc5804::{
        authenticate::*,
        capability::*,
        checkscript::*,
        deletescript::*,
        getscript::*,
        greeting::*,
        havespace::*,
        listscripts::*,
        logout::*,
        noop::*,
        putscript::*,
        raw::*,
        renamescript::*,
        response::{ManagesieveCompletion, ManagesieveResponse, ManagesieveStatus},
        setactive::*,
        starttls::*,
        unauthenticate::*,
    },
    send::{ManagesieveCommandError, ManagesieveCommandFailure, ManagesieveCommandSendError},
    session::*,
};

#[cfg(feature = "std")]
#[doc(inline)]
pub use connect::ManagesieveClientStdConnectOptions;

/// Errors returned by the client surfaces.
#[derive(Debug)]
pub enum ManagesieveClientError {
    /// A command failed, one of those with no failure of their own: its
    /// `command` field names it.
    Command(ManagesieveCommandError),
    /// The greeting coroutine failed.
    Greeting(ManagesieveGreetingGetError),
    /// The STARTTLS coroutine failed.
    StartTls(ManagesieveStartTlsError),
    /// The AUTHENTICATE coroutine failed.
    Authenticate(ManagesieveAuthenticateError),
    /// The GETSCRIPT coroutine failed.
    ScriptGet(ManagesieveScriptGetError),
    /// The raw passthrough coroutine failed.
    Raw(ManagesieveRawError),
    /// The session-opening coroutine failed.
    SessionOpen(ManagesieveSessionOpenError),
    /// The ALPN protocols of the TLS options and of the session options
    /// differ, so [`ManagesieveClientStd::connect`] cannot tell which to
    /// offer.
    AlpnConflict {
        /// The ALPN protocols of the TLS options.
        tls: Vec<String>,
        /// The ALPN protocols of the session options.
        session: Vec<String>,
    },
    /// The session options name a network profile other than the
    /// default, while [`ManagesieveClientStd`] holds the settings of
    /// profile 0 only: [`ManagesieveClientStd::connect`] fails with it
    /// before opening a socket.
    ProfileUnsupported(NetProfile),
    /// The implementor's own transport failed.
    ///
    /// [`ManagesieveClientStd`] reports its network failures through the
    /// coroutine errors; this variant exists for implementors whose
    /// failures are something else, such as a JNI upcall or a
    /// runtime-specific socket error.
    Transport(Box<dyn Error + Send + Sync>),
    /// An earlier command lost the connection (see
    /// [`is_connection_lost`](Self::is_connection_lost)), so this one
    /// was refused unwritten: what is left of a response on the stream
    /// would answer it, or the session on it is over.
    ConnectionLost,
}

impl fmt::Display for ManagesieveClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Command(err) => fmt::Display::fmt(err, f),
            Self::Greeting(err) => fmt::Display::fmt(err, f),
            Self::StartTls(err) => fmt::Display::fmt(err, f),
            Self::Authenticate(err) => fmt::Display::fmt(err, f),
            Self::ScriptGet(err) => fmt::Display::fmt(err, f),
            Self::Raw(err) => fmt::Display::fmt(err, f),
            Self::SessionOpen(err) => fmt::Display::fmt(err, f),
            Self::AlpnConflict { tls, session } => write!(
                f,
                "ManageSieve ALPN conflict: TLS options offer {tls:?}, session options {session:?}"
            ),
            Self::ProfileUnsupported(profile) => write!(
                f,
                "ManageSieve network profile {} unsupported: the std client connects with profile 0 only",
                profile.0
            ),
            Self::Transport(err) => fmt::Display::fmt(err, f),
            Self::ConnectionLost => {
                f.write_str("ManageSieve connection lost: reconnect before sending a command")
            }
        }
    }
}

impl Error for ManagesieveClientError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Command(err) => err.source(),
            Self::Greeting(err) => err.source(),
            Self::StartTls(err) => err.source(),
            Self::Authenticate(err) => err.source(),
            Self::ScriptGet(err) => err.source(),
            Self::Raw(err) => err.source(),
            Self::SessionOpen(err) => err.source(),
            Self::Transport(err) => err.source(),
            _ => None,
        }
    }
}

impl From<ManagesieveCommandError> for ManagesieveClientError {
    fn from(err: ManagesieveCommandError) -> Self {
        Self::Command(err)
    }
}

impl From<ManagesieveGreetingGetError> for ManagesieveClientError {
    fn from(err: ManagesieveGreetingGetError) -> Self {
        Self::Greeting(err)
    }
}

impl From<ManagesieveStartTlsError> for ManagesieveClientError {
    fn from(err: ManagesieveStartTlsError) -> Self {
        Self::StartTls(err)
    }
}

impl From<ManagesieveAuthenticateError> for ManagesieveClientError {
    fn from(err: ManagesieveAuthenticateError) -> Self {
        Self::Authenticate(err)
    }
}

impl From<ManagesieveScriptGetError> for ManagesieveClientError {
    fn from(err: ManagesieveScriptGetError) -> Self {
        Self::ScriptGet(err)
    }
}

impl From<ManagesieveRawError> for ManagesieveClientError {
    fn from(err: ManagesieveRawError) -> Self {
        Self::Raw(err)
    }
}

impl From<ManagesieveSessionOpenError> for ManagesieveClientError {
    fn from(err: ManagesieveSessionOpenError) -> Self {
        Self::SessionOpen(err)
    }
}

impl ManagesieveClientError {
    /// Whether no command may run on the stream again: the command left
    /// it out of step with the server, or ended the session on it.
    ///
    /// ManageSieve has no tags: a response is the one following its
    /// command. A command failing after its write may leave the rest of
    /// its response on the stream, which would answer the next command.
    /// That is the case of a network failure or a read deadline passed,
    /// the end of the stream, a line that does not lex or parse, a
    /// response past [`MAX_RESPONSE`], an AUTHENTICATE cancellation not
    /// written or whose reply was not read whole, a challenge left
    /// unanswered, a greeting or a STARTTLS OK carrying more bytes (the
    /// session refused, the server waiting for a TLS handshake after
    /// STARTTLS), a failed TLS upgrade, a failure of the implementor's
    /// transport, and [`ConnectionLost`](Self::ConnectionLost) itself.
    ///
    /// The session ends on a BYE, whichever command it answered, the
    /// server closing the connection after it, and on an AUTHENTICATE the
    /// server accepted while the client refused its final answer
    /// ([`Unverified`]): the server holds a session the client did not
    /// verify.
    ///
    /// A NO read whole loses nothing, and neither does a refusal before
    /// any write, nor a mechanism refusing a challenge, the exchange
    /// cancelled. The raw passthrough returns a BYE in its response, not
    /// in an error: its caller reads the status.
    ///
    /// [`Unverified`]: ManagesieveAuthenticateError::Unverified
    pub fn is_connection_lost(&self) -> bool {
        use ManagesieveAuthenticateError as Auth;
        use ManagesieveGreetingGetError as Greeting;
        use ManagesieveSessionOpenError as Session;
        use ManagesieveStartTlsError as StartTls;

        let mut source: Option<&(dyn core::error::Error + 'static)> = Some(self);

        while let Some(err) = source {
            if err.is::<ManagesieveCommandSendError>() || err.is::<NetError>() {
                return true;
            }

            source = err.source();
        }

        let rejection = self.rejection();

        if rejection.is_some_and(|completion| completion.status == ManagesieveStatus::Bye) {
            return true;
        }

        match self {
            Self::ConnectionLost
            | Self::Transport(_)
            | Self::Raw(ManagesieveRawError::Send(_))
            | Self::SessionOpen(Session::Net(_)) => true,
            Self::Command(err) | Self::ScriptGet(ManagesieveScriptGetError::Command(err)) => {
                match &err.failure {
                    ManagesieveCommandFailure::Send(_) => true,
                    ManagesieveCommandFailure::Rejected(_) => false,
                }
            }
            Self::Greeting(err) | Self::SessionOpen(Session::Greeting(err)) => match err {
                Greeting::Injection | Greeting::Send(_) => true,
                Greeting::Rejected(_) => false,
            },
            Self::StartTls(err) | Self::SessionOpen(Session::StartTls(err)) => match err {
                StartTls::Injection | StartTls::Send(_) => true,
                StartTls::Rejected(_) => false,
            },
            Self::Authenticate(err) | Self::SessionOpen(Session::Authenticate(err)) => match err {
                Auth::InvalidChallenge
                | Auth::CancelFailed { .. }
                | Auth::Unverified(_)
                | Auth::ParseResponse(_)
                | Auth::Send(_) => true,
                Auth::Rejected(_)
                | Auth::UnsupportedMechanism(_)
                | Auth::UnexpectedOk
                | Auth::InvalidBase64
                | Auth::Anonymous(_)
                | Auth::External(_)
                | Auth::Login(_)
                | Auth::Plain(_)
                | Auth::Oauthbearer(_)
                | Auth::Xoauth2(_) => false,
                Auth::Capability(err) => match &err.failure {
                    ManagesieveCommandFailure::Send(_) => true,
                    ManagesieveCommandFailure::Rejected(_) => false,
                },
                #[cfg(feature = "cram-md5")]
                Auth::CramMd5(_) => false,
                #[cfg(feature = "scram")]
                Auth::Scram(_) => false,
            },
            Self::ScriptGet(ManagesieveScriptGetError::MissingScript)
            | Self::SessionOpen(
                Session::StartTlsOverTls
                | Session::StartTlsOverUnix
                | Session::StartTlsUnsupported
                | Session::CleartextAuth(_),
            )
            | Self::AlpnConflict { .. }
            | Self::ProfileUnsupported(_) => false,
            #[cfg(feature = "url")]
            Self::SessionOpen(Session::UrlMissingHost(_) | Session::UrlUnsupportedScheme(..)) => {
                false
            }
        }
    }

    /// The NO or BYE completion the server refused the command with, or a
    /// step of the session opening.
    fn rejection(&self) -> Option<&ManagesieveCompletion> {
        use ManagesieveAuthenticateError as Auth;
        use ManagesieveGreetingGetError as Greeting;
        use ManagesieveSessionOpenError as Session;
        use ManagesieveStartTlsError as StartTls;

        match self {
            Self::Command(err)
            | Self::ScriptGet(ManagesieveScriptGetError::Command(err))
            | Self::Authenticate(Auth::Capability(err))
            | Self::SessionOpen(Session::Authenticate(Auth::Capability(err))) => err.rejection(),
            Self::Greeting(Greeting::Rejected(completion))
            | Self::StartTls(StartTls::Rejected(completion))
            | Self::Authenticate(Auth::Rejected(completion))
            | Self::SessionOpen(
                Session::Greeting(Greeting::Rejected(completion))
                | Session::StartTls(StartTls::Rejected(completion))
                | Session::Authenticate(Auth::Rejected(completion)),
            ) => Some(completion),
            Self::Greeting(_)
            | Self::StartTls(_)
            | Self::Authenticate(_)
            | Self::ScriptGet(_)
            | Self::Raw(_)
            | Self::SessionOpen(_)
            | Self::AlpnConflict { .. }
            | Self::ProfileUnsupported(_)
            | Self::Transport(_)
            | Self::ConnectionLost => None,
        }
    }
}

/// Emits the [`ManagesieveClient`] and [`ManagesieveClientAsync`]
/// command surfaces from a single list of delegations.
///
/// Both traits carry the same one-line bodies, differing only in
/// whether they hand back a value or a future. Writing them twice is
/// how two implementations of one thing drift apart, so the list is
/// written once and expanded twice.
///
/// The invocation opens with `|handle|`, the name its command expressions
/// give the stream they run on: each generated body binds it to
/// `self.handle()` first, hygiene keeping the expressions from naming
/// `self` themselves.
macro_rules! managesieve_client_commands {
    (
        |$h:ident|
        $(
            $(#[$meta:meta])*
            fn $name:ident($($arg:ident: $ty:ty),* $(,)?) -> $out:ty {
                $coroutine:expr
            }
        )*
    ) => {
        /// Blocking ManageSieve command surface: implement [`run`] and
        /// inherit every command.
        ///
        /// [`ManagesieveClientStd`] implements it over pimalaya-stream's
        /// `NetHost`; a caller whose transport is its own (an
        /// application's host, a JNI upcall bridge, an in-memory test
        /// double) implements the same one method and gets the rest.
        ///
        /// The commands are coroutines over the [`Managesieve`]
        /// vocabulary on the stream [`handle`] names, [`HANDLE`] by
        /// default. The session opener is not defaulted here: it asks to
        /// connect, which an implementation wires on its own, as
        /// [`ManagesieveClientStd::connect`] does.
        ///
        /// [`run`] takes any future, as io-free pumps them: a coroutine of
        /// another vocabulary, or a future that is no coroutine at all,
        /// compiles and panics at its first resume. The commands below run
        /// over [`Managesieve`] only.
        ///
        /// ManageSieve has no tags, so a command failing after its write
        /// can leave the rest of its response on the stream, where it would
        /// answer the next command, and a server ends the session with a
        /// BYE when it wants. An implementation of [`run`] on its own
        /// host must do what [`ManagesieveClientStd`] does: once a command
        /// failed with an error whose [`is_connection_lost`] is true, refuse
        /// every command on that stream, with
        /// [`ManagesieveClientError::ConnectionLost`], until it is
        /// reconnected.
        ///
        /// The trait is not dyn-compatible, because [`run`] is generic.
        ///
        /// [`run`]: Self::run
        /// [`handle`]: Self::handle
        /// [`is_connection_lost`]: ManagesieveClientError::is_connection_lost
        pub trait ManagesieveClient {
            /// Runs a coroutine to completion, answering its read and
            /// write requests against the transport.
            ///
            /// The coroutines read with no deadline of their own: a host
            /// sets its own, as [`ManagesieveClientStd`] does with the
            /// read timeout of its `NetHost`, or a silent server holds a
            /// command for ever.
            fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, ManagesieveClientError>
            where
                F: Future<Output = Result<T, E>>,
                ManagesieveClientError: From<E>;

            /// The handle the commands run on: [`HANDLE`] unless the
            /// implementation tracks the one its session opened.
            fn handle(&self) -> Handle {
                HANDLE
            }

            $(
                $(#[$meta])*
                fn $name(&mut self, $($arg: $ty),*) -> Result<$out, ManagesieveClientError> {
                    let $h = self.handle();
                    self.run($coroutine)
                }
            )*
        }

        /// Async ManageSieve command surface, the [`ManagesieveClient`]
        /// twin for callers whose transport is a future.
        ///
        /// The coroutines know nothing of the runtime: [`run`] answers
        /// their requests with the transport's own futures between two
        /// resumes. The `Send` bounds keep every command spawnable: a
        /// plain `async fn` in a trait cannot promise that the future it
        /// returns is `Send`, so the return types are spelled out as
        /// `impl Future<..> + Send`, with `Send` as a supertrait so
        /// `&mut Self` carries through. [`ManagesieveClient`] carries no
        /// such bound: a blocking call returns a value, and requiring
        /// `Send` there would exclude a client built on a thread-affine
        /// handle.
        ///
        /// An implementation of [`run`] refuses every command once one lost
        /// the connection, as [`ManagesieveClient`] says. A [`run`] future
        /// dropped before it completes (a timeout, a `select`) leaves the
        /// response of its command on the stream, so an implementation must
        /// not run the next command on it: it opens a new stream, or
        /// refuses with io-free's [`RunGuard`], returned as a lost
        /// connection.
        ///
        /// [`run`]: Self::run
        /// [`RunGuard`]: io_free::run::RunGuard
        pub trait ManagesieveClientAsync: Send {
            /// Runs a coroutine to completion, answering its read and
            /// write requests against the transport.
            ///
            /// The coroutines read with no deadline of their own: a host
            /// sets its own, as [`ManagesieveClientStd`] does with the
            /// read timeout of its `NetHost`, or a silent server holds a
            /// command for ever.
            fn run<F, T, E>(
                &mut self,
                coroutine: F,
            ) -> impl Future<Output = Result<T, ManagesieveClientError>> + Send
            where
                F: Future<Output = Result<T, E>> + Send,
                T: Send,
                E: Send,
                ManagesieveClientError: From<E>;

            /// The handle the commands run on: [`HANDLE`] unless the
            /// implementation tracks the one its session opened.
            fn handle(&self) -> Handle {
                HANDLE
            }

            $(
                $(#[$meta])*
                fn $name(
                    &mut self,
                    $($arg: $ty),*
                ) -> impl Future<Output = Result<$out, ManagesieveClientError>> + Send {
                    let $h = self.handle();
                    async move { self.run($coroutine).await }
                }
            )*
        }
    };
}

/// The vocabulary token every client command runs with.
pub const IO: Io<Managesieve> = Io::new();

/// The handle a client runs its commands on by default, the first one a
/// host gives.
pub const HANDLE: Handle = Handle(0);

managesieve_client_commands! {
    |handle|

    /// Reads the capabilities a server sends unprompted. A session
    /// opened by a host reads them itself: this is for one opened by
    /// hand.
    fn greeting() -> ManagesieveCapabilities {
        managesieve_greeting_get(IO, handle)
    }

    /// `CAPABILITY` (RFC 5804 §2.4), asking for the current set.
    fn capability() -> ManagesieveCapabilities {
        managesieve_capability_get(IO, handle)
    }

    /// `STARTTLS` (RFC 5804 §2.2).
    ///
    /// On success the caller upgrades the stream to TLS under the same
    /// handle, running io-free's `tls_upgrade` through
    /// [`run`](Self::run), then calls [`greeting`](Self::greeting) again:
    /// the server re-issues its capabilities over TLS, and the cleartext
    /// ones are not to be trusted. [`ManagesieveClientStd::connect`] does
    /// all of it when its session options ask for STARTTLS. Bytes the
    /// server sent past its OK fail the command with
    /// [`ManagesieveStartTlsError::Injection`]: the upgrade must not
    /// happen. The module documentation shows the upgrade.
    fn starttls() -> () {
        managesieve_start_tls(IO, handle)
    }

    /// `AUTHENTICATE` (RFC 5804 §2.1), running any mechanism io-sasl
    /// computes.
    ///
    /// Returns the capabilities read back afterwards when
    /// `opts.ensure_capabilities` asked for them, and an empty set
    /// otherwise.
    fn authenticate(
        sasl: Sasl,
        opts: ManagesieveAuthenticateOptions,
    ) -> ManagesieveCapabilities {
        managesieve_authenticate(IO, handle, sasl, opts)
    }

    /// `LOGOUT` (RFC 5804 §2.3).
    fn logout() -> () {
        managesieve_logout(IO, handle)
    }

    /// `NOOP` (RFC 5804 §2.13), returning the tag the server echoed.
    fn noop(tag: Option<&str>) -> Option<String> {
        managesieve_noop(IO, handle, tag)
    }

    /// `UNAUTHENTICATE` (RFC 5804 §2.14.1).
    fn unauthenticate() -> () {
        managesieve_unauthenticate(IO, handle)
    }

    /// `HAVESPACE` (RFC 5804 §2.5), asking whether a script would fit.
    fn have_space(name: &str, size: u32) -> () {
        managesieve_have_space(IO, handle, name, size)
    }

    /// `LISTSCRIPTS` (RFC 5804 §2.7).
    fn script_list() -> Vec<ManagesieveScript> {
        managesieve_script_list(IO, handle)
    }

    /// `GETSCRIPT` (RFC 5804 §2.9), returning the script bytes.
    fn script_get(name: &str) -> Vec<u8> {
        managesieve_script_get(IO, handle, name)
    }

    /// `PUTSCRIPT` (RFC 5804 §2.6), returning the warning text the
    /// server attached to an accepted script, if any.
    fn script_put(name: &str, script: &[u8]) -> Option<String> {
        managesieve_script_put(IO, handle, name, script)
    }

    /// `CHECKSCRIPT` (RFC 5804 §2.12), returning the warning text the
    /// server attached to a valid script, if any.
    fn script_check(script: &[u8]) -> Option<String> {
        managesieve_script_check(IO, handle, script)
    }

    /// `SETACTIVE` (RFC 5804 §2.8), [`None`] deactivating whichever
    /// script is active.
    fn script_activate(name: Option<&str>) -> () {
        managesieve_script_activate(IO, handle, name)
    }

    /// `DELETESCRIPT` (RFC 5804 §2.10).
    fn script_delete(name: &str) -> () {
        managesieve_script_delete(IO, handle, name)
    }

    /// `RENAMESCRIPT` (RFC 5804 §2.11).
    fn script_rename(name: &str, new_name: &str) -> () {
        managesieve_script_rename(IO, handle, name, new_name)
    }

    /// Sends an arbitrary command and returns its response verbatim,
    /// rejections included.
    ///
    /// The CRLF is added when the caller left it out. A command
    /// carrying a literal is passed whole, marker and octets together.
    fn raw(command: &[u8]) -> ManagesieveResponse {
        managesieve_raw(IO, handle, command)
    }
}

/// How long a read of [`ManagesieveClientStd`] waits for the server, by
/// default: 60 s, what the streams of pimalaya-stream waited before.
///
/// It bounds the connect, the TLS handshake of a connect or an upgrade,
/// and each write to a server not reading as well, as the read, connect
/// and write timeouts of pimalaya-stream's [`NetHost`].
#[cfg(feature = "std")]
pub const MANAGESIEVE_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// The capacity the read buffer of [`ManagesieveClientStd`] starts with.
#[cfg(feature = "std")]
const READ_BUFFER_SIZE: usize = 16 * 1024;

/// The most the read buffer of [`ManagesieveClientStd`] grows to: past
/// the largest response a command reads, so that a response too long
/// fails in its coroutine, with [`ResponseTooLarge`], before the buffer is
/// full.
///
/// [`ResponseTooLarge`]: crate::send::ManagesieveCommandSendError::ResponseTooLarge
#[cfg(feature = "std")]
const READ_BUFFER_LIMIT: usize = 2 * MAX_RESPONSE;

/// Protocol constants rather than client state, they live next to the
/// scheme table in the session module and stay reachable without the std
/// feature; re-exported here for the config layers reaching them through
/// this path.
pub use crate::session::{default_alpn, default_port};

/// Std-blocking ManageSieve client: pimalaya-stream's [`NetHost`], the
/// handle of the stream its commands run on and the buffer the
/// coroutines read its responses in.
///
/// It is built by [`connect`](Self::connect) only, the host opening the
/// stream. The buffer outlives every command, so bytes a response left
/// unread reach the next command, and a TLS upgrade asked while any is
/// unread is refused before the host sees it: plaintext never passes for
/// bytes read over TLS.
///
/// Once a command failed with an error whose
/// [`is_connection_lost`](ManagesieveClientError::is_connection_lost) is
/// true, every command is refused unwritten with
/// [`ManagesieveClientError::ConnectionLost`]: what is left of a response
/// on the stream would answer it, or the session on it is over. A new
/// client from [`connect`](Self::connect) reconnects.
#[cfg(feature = "std")]
pub struct ManagesieveClientStd {
    host: NetHost,
    handle: Handle,
    buffer: ReadBuffer,
    lost: bool,
}

#[cfg(feature = "std")]
impl ManagesieveClient for ManagesieveClientStd {
    fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, ManagesieveClientError>
    where
        F: Future<Output = Result<T, E>>,
        ManagesieveClientError: From<E>,
    {
        if self.lost {
            return Err(ManagesieveClientError::ConnectionLost);
        }

        let coroutine = pin!(coroutine);
        let output = self.pump(coroutine).map_err(ManagesieveClientError::from);

        if output
            .as_ref()
            .is_err_and(ManagesieveClientError::is_connection_lost)
        {
            self.lost = true;
        }

        output
    }

    fn handle(&self) -> Handle {
        self.handle
    }
}

#[cfg(feature = "std")]
impl ManagesieveClientStd {
    /// Builds a client running its commands on `handle` of `host`.
    fn with_host(host: NetHost, handle: Handle) -> Self {
        Self {
            host,
            handle,
            buffer: ReadBuffer::new(READ_BUFFER_SIZE, READ_BUFFER_LIMIT),
            lost: false,
        }
    }

    /// Default ALPN protocol identifiers offered during the TLS
    /// handshake, which is an empty list: ManageSieve registers none.
    ///
    /// Delegates to [`session::default_alpn`], where the protocol
    /// constants live; a caller without the std feature reaches them
    /// there.
    ///
    /// [`session::default_alpn`]: crate::session::default_alpn
    pub fn default_alpn() -> Vec<String> {
        default_alpn()
    }

    /// The default ManageSieve port, 4190 whatever the scheme.
    ///
    /// Delegates to [`session::default_port`], where the scheme table
    /// lives.
    ///
    /// [`session::default_port`]: crate::session::default_port
    pub fn default_port(scheme: &str) -> u16 {
        default_port(scheme)
    }

    /// Runs a coroutine over [`Managesieve`] to completion, each network
    /// request answered by the host, a read asking no timeout waiting the
    /// host's read timeout at most.
    ///
    /// The coroutine comes behind a trait object, so this loop compiles
    /// once per output type, not once per command.
    fn pump<O>(&mut self, coroutine: Pin<&mut dyn Future<Output = O>>) -> O {
        let Self { host, buffer, .. } = self;
        let mut pump = Pump::<Managesieve, _, _>::new(coroutine, buffer);

        loop {
            match pump.resume() {
                PumpState::Yielded {
                    request: ManagesieveYield::Net(ask),
                    answer,
                } => host.answer(ask, answer),
                PumpState::Complete(output) => break output,
            }
        }
    }
}

#[cfg(feature = "std")]
impl fmt::Debug for ManagesieveClientStd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagesieveClientStd")
            .field("handle", &self.handle)
            .finish_non_exhaustive()
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use std::{
        io::{ErrorKind, Read, Write},
        net::TcpListener,
        thread,
        time::Instant,
    };

    use alloc::{format, string::ToString};

    use io_free::net::{NetEndpoint, NetError};
    use io_sasl::{
        mechanism::SaslMechanism,
        rfc4616::plain::{SaslPlainCreds, SaslPlainError},
    };
    use pimalaya_stream::proxy::Proxy;
    use url::Url;

    use crate::{
        client::*,
        coroutine::script::{Scripted, Step, Step::*},
        rfc5804::response::{
            ManagesieveCompletion, ManagesieveResponseParseError, ManagesieveStatus,
        },
        send::{ManagesieveCommandError, ManagesieveCommandFailure, ManagesieveCommandSendError},
    };

    const AUTH_PLAIN: &[u8] = b"AUTHENTICATE \"PLAIN\" \"AGFsaWNlAHNlY3JldA==\"\r\n";

    /// A server going silent mid-command fails the command once the read
    /// deadline passed, rather than blocking for ever.
    #[test]
    fn a_silent_server_fails_the_command_at_its_read_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.write_all(b"\"VERSION\" \"1.0\"\r\nOK\r\n").unwrap();
            let mut noop = [0; 6];
            stream.read_exact(&mut noop).unwrap();
            thread::sleep(Duration::from_secs(2));
        });

        let url = Url::parse(&format!("sieve://127.0.0.1:{port}")).unwrap();
        let opts = ManagesieveClientStdConnectOptions {
            proxy: Proxy::None,
            read_timeout: Some(Duration::from_millis(200)),
            ..Default::default()
        };
        let (mut client, _) = ManagesieveClientStd::connect(&url, opts).unwrap();

        let start = Instant::now();
        let err = client.noop(None).unwrap_err();

        assert!(start.elapsed() < Duration::from_secs(1), "{err:?}");
        assert!(
            matches!(
                err,
                ManagesieveClientError::Command(ManagesieveCommandError {
                    command: "NOOP",
                    failure: ManagesieveCommandFailure::Send(ManagesieveCommandSendError::Net(
                        NetError::TimedOut
                    )),
                })
            ),
            "{err:?}"
        );
        server.join().unwrap();
    }

    /// A server accepting the connection and never answering the
    /// ClientHello fails an implicit TLS connect once the read deadline
    /// passed, the handshake bounded as the reads are.
    #[test]
    fn a_silent_tls_peer_fails_the_connect_at_the_read_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let _server = thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            thread::sleep(Duration::from_secs(5));
        });

        let (tx, rx) = std::sync::mpsc::channel();

        thread::spawn(move || {
            let url = Url::parse(&format!("sieves://127.0.0.1:{port}")).unwrap();
            let opts = ManagesieveClientStdConnectOptions {
                proxy: Proxy::None,
                read_timeout: Some(Duration::from_millis(200)),
                ..Default::default()
            };
            let _ = tx.send(ManagesieveClientStd::connect(&url, opts).map(|_| ()));
        });

        let res = rx.recv_timeout(Duration::from_secs(2));
        let res = res.expect("connect still blocked 2 s after a 200 ms deadline");
        let err = res.unwrap_err();

        assert!(
            matches!(
                err,
                ManagesieveClientError::SessionOpen(ManagesieveSessionOpenError::Net(
                    NetError::TimedOut
                ))
            ),
            "{err:?}"
        );
    }

    /// A server that stops reading fails a large PUTSCRIPT once the read
    /// deadline passed, the write bounded as the reads are, and loses the
    /// connection.
    #[test]
    fn a_peer_not_reading_fails_a_write_at_the_read_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let _server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.write_all(b"OK\r\n").unwrap();
            thread::sleep(Duration::from_secs(5));
        });

        let mut client = connect_to(port, Some(Duration::from_millis(200)));
        let (tx, rx) = std::sync::mpsc::channel();

        thread::spawn(move || {
            let put = client.script_put("big", &alloc::vec![b'#'; 64 << 20]);
            let _ = tx.send((put.map(|_| ()), client.noop(None).map(|_| ())));
        });

        let res = rx.recv_timeout(Duration::from_secs(2));
        let (put, next) = res.expect("PUTSCRIPT still writing 2 s after a 200 ms deadline");
        let err = put.unwrap_err();

        assert!(
            matches!(
                err,
                ManagesieveClientError::Command(ManagesieveCommandError {
                    command: "PUTSCRIPT",
                    failure: ManagesieveCommandFailure::Send(ManagesieveCommandSendError::Net(
                        NetError::TimedOut
                    )),
                })
            ),
            "{err:?}"
        );
        assert!(
            matches!(next, Err(ManagesieveClientError::ConnectionLost)),
            "{next:?}"
        );
    }

    /// The std client holds the settings of network profile 0 only: session
    /// options naming another fail the connect before any socket opens.
    #[test]
    fn a_profile_other_than_the_default_fails_the_connect_unopened() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();

        let url = Url::parse(&format!("sieve://127.0.0.1:{port}")).unwrap();
        let opts = ManagesieveClientStdConnectOptions {
            proxy: Proxy::None,
            session: ManagesieveSessionOpenOptions {
                profile: NetProfile(3),
                ..Default::default()
            },
            read_timeout: Some(Duration::from_millis(200)),
            ..Default::default()
        };
        let err = ManagesieveClientStd::connect(&url, opts).unwrap_err();

        assert!(
            matches!(
                err,
                ManagesieveClientError::ProfileUnsupported(NetProfile(3))
            ),
            "{err:?}"
        );
        assert_eq!(
            err.to_string(),
            "ManageSieve network profile 3 unsupported: the std client connects with profile 0 only"
        );
        assert!(!err.is_connection_lost());

        let accepted = listener.accept().map(|_| ());
        assert!(
            matches!(&accepted, Err(err) if err.kind() == ErrorKind::WouldBlock),
            "{accepted:?}"
        );
    }

    /// The vocabulary embeds io-free's whole network group, so the host
    /// answers a close as it answers the commands, and the stream is gone
    /// for the next one.
    #[test]
    fn a_connected_client_closes_its_stream_through_run() {
        let (port, server) = serve(|stream| {
            stream.write_all(b"OK\r\n").unwrap();
        });

        let mut client = connect_to(port, None);
        let handle = client.handle();

        client
            .run(async move {
                let close = IO.close(handle).await;
                close.map_err(ManagesieveSessionOpenError::from)
            })
            .unwrap();
        server.join().unwrap();

        let err = client.noop(None).unwrap_err();
        assert!(err.is_connection_lost(), "{err:?}");
    }

    /// A client built by `connect` runs its commands on the stream its
    /// session opened, the greeting already read; with a first
    /// connection on the host, that stream is not the default handle.
    #[test]
    fn a_connected_client_runs_its_commands_on_the_opened_handle() {
        let (port, server) = serve(|stream| {
            stream.write_all(b"OK\r\n").unwrap();
            let mut noop = [0; 6];
            stream.read_exact(&mut noop).unwrap();
            assert_eq!(&noop, b"NOOP\r\n");
            stream.write_all(b"OK\r\n").unwrap();
        });

        let mut client = connect_to(port, None);
        assert_eq!(client.handle(), HANDLE);
        client.noop(None).unwrap();
        drop(client);
        server.join().unwrap();

        let (first, idle) = serve(|_| {});
        let (second, server) = serve(|stream| {
            stream.write_all(b"OK\r\n").unwrap();
            let mut noop = [0; 6];
            stream.read_exact(&mut noop).unwrap();
            assert_eq!(&noop, b"NOOP\r\n");
            stream.write_all(b"OK\r\n").unwrap();
        });

        let host = NetHost::new(Default::default(), Proxy::None);
        let mut client = ManagesieveClientStd::with_host(host, HANDLE);
        let endpoint = |port| NetEndpoint::Tcp {
            host: String::from("127.0.0.1"),
            port,
        };

        let opened = client.run(async {
            let connect = IO.connect(endpoint(first), Default::default()).await;
            connect.map_err(ManagesieveSessionOpenError::from)
        });
        assert_eq!(opened.unwrap(), HANDLE);

        let transport = ManagesieveSessionTransport::Tcp {
            host: String::from("127.0.0.1"),
            port: second,
        };
        client
            .session_open(&transport, None, Default::default())
            .unwrap();

        assert_eq!(client.handle(), Handle(1));
        client.noop(None).unwrap();
        drop(client);
        server.join().unwrap();
        idle.join().unwrap();
    }

    /// A command failing at its read deadline leaves its response on the
    /// wire, which would answer the next command: that one is refused
    /// unwritten.
    #[test]
    fn a_timed_out_response_answers_no_later_command() {
        let (port, server) = serve(|stream| {
            stream.write_all(b"OK\r\n").unwrap();
            let mut list = [0; 13];
            stream.read_exact(&mut list).unwrap();
            assert_eq!(&list, b"LISTSCRIPTS\r\n");
            thread::sleep(Duration::from_millis(300));
            let _ = stream.write_all(b"\"main\" ACTIVE\r\nOK\r\n");
        });

        let mut client = connect_to(port, Some(Duration::from_millis(200)));
        let err = client.script_list().unwrap_err();
        assert!(format!("{err:?}").contains("TimedOut"), "{err:?}");
        assert!(err.is_connection_lost(), "{err:?}");

        let deleted = client.script_delete("x");
        drop(client);
        server.join().unwrap();

        assert!(
            matches!(deleted, Err(ManagesieveClientError::ConnectionLost)),
            "{deleted:?}"
        );
    }

    /// A line that does not lex stays in the buffer, and would fail every
    /// later command after writing it: those are refused unwritten.
    #[test]
    fn a_malformed_line_fails_no_later_command() {
        let (port, server) = serve(|stream| {
            stream.write_all(b"OK\r\n").unwrap();
            let mut noop = [0; 6];
            stream.read_exact(&mut noop).unwrap();
            stream.write_all(b"OK \"unterminated\r\n").unwrap();
        });

        let mut client = connect_to(port, None);
        let err = client.noop(None).unwrap_err();
        assert!(err.is_connection_lost(), "{err:?}");

        let again = client.noop(None);
        drop(client);
        server.join().unwrap();

        assert!(
            matches!(again, Err(ManagesieveClientError::ConnectionLost)),
            "{again:?}"
        );
    }

    /// A cancellation whose reply was not read whole leaves the stream
    /// inside it: the commands after it are refused unwritten.
    #[test]
    fn an_unread_cancellation_reply_fails_every_later_command() {
        let (port, server) = serve(|stream| {
            stream.write_all(b"\"SASL\" \"PLAIN\"\r\nOK\r\n").unwrap();
            let mut auth = [0; 45];
            stream.read_exact(&mut auth).unwrap();
            assert_eq!(
                &auth[..],
                b"AUTHENTICATE \"PLAIN\" \"AGFsaWNlAHNlY3JldA==\"\r\n"
            );
            stream.write_all(b"\"\"\r\n").unwrap();
            let mut cancel = [0; 5];
            stream.read_exact(&mut cancel).unwrap();
            assert_eq!(&cancel, b"\"*\"\r\n");
            stream.write_all(b"NO \"abort").unwrap();
            thread::sleep(Duration::from_millis(300));
            let _ = stream.write_all(b"ed\"\r\n");
        });

        let mut client = connect_to(port, Some(Duration::from_millis(200)));
        let creds = SaslPlainCreds {
            authzid: None,
            authcid: String::from("alice"),
            passwd: String::from("secret").into(),
        };
        let opts = ManagesieveAuthenticateOptions {
            initial_response: true,
            ..Default::default()
        };
        let err = client.authenticate(creds.into(), opts).unwrap_err();
        assert!(err.is_connection_lost(), "{err:?}");

        let again = client.noop(None);
        drop(client);
        server.join().unwrap();

        assert!(
            matches!(again, Err(ManagesieveClientError::ConnectionLost)),
            "{again:?}"
        );
    }

    /// A NO read whole, even one ending an AUTHENTICATE cancelled
    /// properly, leaves the stream between two responses: the next command
    /// runs.
    #[test]
    fn a_refusal_read_whole_keeps_the_connection() {
        let (port, server) = serve(|stream| {
            stream.write_all(b"OK\r\n").unwrap();
            let mut delete = [0; 18];
            stream.read_exact(&mut delete).unwrap();
            assert_eq!(&delete, b"DELETESCRIPT \"x\"\r\n");
            stream
                .write_all(b"NO (NONEXISTENT) \"no such script\"\r\n")
                .unwrap();
            let mut noop = [0; 6];
            stream.read_exact(&mut noop).unwrap();
            stream.write_all(b"OK\r\n").unwrap();
        });

        let mut client = connect_to(port, None);
        let err = client.script_delete("x").unwrap_err();
        assert!(!err.is_connection_lost(), "{err:?}");

        client.noop(None).unwrap();
        drop(client);
        server.join().unwrap();
    }

    /// A BYE closes the session: the commands after it are refused
    /// unwritten, where they failed on the end of the stream.
    #[test]
    fn a_bye_fails_every_later_command() {
        let (port, server) = serve(|stream| {
            stream.write_all(b"OK\r\n").unwrap();
            let mut noop = [0; 6];
            stream.read_exact(&mut noop).unwrap();
            assert_eq!(&noop, b"NOOP\r\n");
            stream.write_all(b"BYE \"shutting down\"\r\n").unwrap();
        });

        let mut client = connect_to(port, None);
        let err = client.noop(None).unwrap_err();
        assert!(
            matches!(
                &err,
                ManagesieveClientError::Command(ManagesieveCommandError {
                    command: "NOOP",
                    failure: ManagesieveCommandFailure::Rejected(completion),
                }) if completion.status == ManagesieveStatus::Bye
            ),
            "{err:?}"
        );
        assert!(err.is_connection_lost(), "{err:?}");

        let listed = client.script_list();
        drop(client);
        server.join().unwrap();

        assert!(
            matches!(listed, Err(ManagesieveClientError::ConnectionLost)),
            "{listed:?}"
        );
    }

    /// A BYE closes the session whichever command it answers, the
    /// greeting and the capabilities AUTHENTICATE reads back included.
    #[test]
    fn a_bye_loses_the_connection_whichever_command_it_answers() {
        const BYE: Step<'static> = Read(b"BYE \"shutting down\"\r\n");

        let steps = [
            BYE,
            Write(b"CAPABILITY\r\n"),
            BYE,
            Write(b"STARTTLS\r\n"),
            BYE,
            Write(AUTH_PLAIN),
            BYE,
            Write(AUTH_PLAIN),
            Read(b"OK\r\n"),
            Write(b"CAPABILITY\r\n"),
            BYE,
            Write(b"LOGOUT\r\n"),
            BYE,
            Write(b"NOOP\r\n"),
            BYE,
            Write(b"UNAUTHENTICATE\r\n"),
            BYE,
            Write(b"HAVESPACE \"main\" 1\r\n"),
            BYE,
            Write(b"LISTSCRIPTS\r\n"),
            BYE,
            Write(b"GETSCRIPT \"main\"\r\n"),
            BYE,
            Write(b"PUTSCRIPT \"main\" {1+}\r\n#\r\n"),
            BYE,
            Write(b"CHECKSCRIPT {1+}\r\n#\r\n"),
            BYE,
            Write(b"SETACTIVE \"main\"\r\n"),
            BYE,
            Write(b"DELETESCRIPT \"main\"\r\n"),
            BYE,
            Write(b"RENAMESCRIPT \"main\" \"old\"\r\n"),
            BYE,
        ];
        let mut client = Scripted::new(&steps);

        let refresh = ManagesieveAuthenticateOptions {
            ensure_capabilities: true,
            ..inline()
        };

        let errs = [
            client.greeting().unwrap_err(),
            client.capability().unwrap_err(),
            client.starttls().unwrap_err(),
            client.authenticate(plain(), inline()).unwrap_err(),
            client.authenticate(plain(), refresh).unwrap_err(),
            client.logout().unwrap_err(),
            client.noop(None).unwrap_err(),
            client.unauthenticate().unwrap_err(),
            client.have_space("main", 1).unwrap_err(),
            client.script_list().unwrap_err(),
            client.script_get("main").unwrap_err(),
            client.script_put("main", b"#").unwrap_err(),
            client.script_check(b"#").unwrap_err(),
            client.script_activate(Some("main")).unwrap_err(),
            client.script_delete("main").unwrap_err(),
            client.script_rename("main", "old").unwrap_err(),
        ];
        client.finish();

        for err in errs {
            assert!(err.is_connection_lost(), "{err:?}");
        }
    }

    /// A BYE closes the session at whichever step of its opening: the
    /// greeting, STARTTLS, AUTHENTICATE.
    #[test]
    fn a_bye_loses_the_connection_at_every_step_of_the_opening() {
        let steps = [
            Read(b"BYE \"too many connections\"\r\n"),
            Read(b"\"STARTTLS\"\r\nOK\r\n"),
            Write(b"STARTTLS\r\n"),
            Read(b"BYE \"shutting down\"\r\n"),
            Read(b"\"SASL\" \"PLAIN\"\r\nOK\r\n"),
            Write(AUTH_PLAIN),
            Read(b"BYE \"shutting down\"\r\n"),
        ];
        let mut client = Scripted::new(&steps);

        let transport = ManagesieveSessionTransport::Tcp {
            host: String::from("localhost"),
            port: 4190,
        };
        let starttls = ManagesieveSessionOpenOptions {
            starttls: true,
            ..Default::default()
        };
        let cleartext = ManagesieveSessionOpenOptions {
            allow_cleartext_auth: true,
            ..Default::default()
        };
        let mut start = |sasl: Option<Sasl>, opts| {
            let start = managesieve_session_start(IO, HANDLE, &transport, sasl, opts);
            client.run(start).unwrap_err()
        };

        let errs = [
            start(None, Default::default()),
            start(None, starttls),
            start(Some(plain()), cleartext),
        ];
        client.finish();

        for err in errs {
            assert!(err.is_connection_lost(), "{err:?}");
        }
    }

    /// A NO to AUTHENTICATE is a refusal read whole: the session is not
    /// authenticated, the stream is between two responses, and the next
    /// command runs.
    #[test]
    fn a_refused_authentication_keeps_the_connection() {
        let (port, server) = serve(|stream| {
            stream.write_all(b"\"SASL\" \"PLAIN\"\r\nOK\r\n").unwrap();
            let mut auth = [0; 45];
            stream.read_exact(&mut auth).unwrap();
            stream
                .write_all(b"NO \"Authentication failed\"\r\n")
                .unwrap();
            let mut noop = [0; 6];
            stream.read_exact(&mut noop).unwrap();
            assert_eq!(&noop, b"NOOP\r\n");
            stream.write_all(b"OK\r\n").unwrap();
        });

        let mut client = connect_to(port, None);
        let err = client.authenticate(plain(), inline()).unwrap_err();
        assert!(!err.is_connection_lost(), "{err:?}");

        client.noop(None).unwrap();
        drop(client);
        server.join().unwrap();
    }

    /// A server signature that does not verify fails an exchange the
    /// server accepted: the session is not one the client may use, and the
    /// commands after it are refused unwritten.
    #[cfg(feature = "scram")]
    #[test]
    fn a_wrong_server_signature_fails_every_later_command() {
        use base64::{Engine, engine::general_purpose::STANDARD as base64};
        use io_sasl::{rfc5801::SaslGs2ChannelBinding, rfc5802::SaslScramCreds};

        const CLIENT_FIRST: &str = "biwsbj11c2VyLHI9ck9wck5HZndFYmVSV2diTkVrcU8=";
        const SERVER_FIRST: &str = "cj1yT3ByTkdmd0ViZVJXZ2JORWtxTyVodllEcFdVYTJSYVRDQWZ1eEZJbGopaE5sRiRrMCxzPVcyMlphSjBTTlk3c29Fc1VFamI2Z1E9PSxpPTQwOTY=";
        const CLIENT_FINAL: &str = "Yz1iaXdzLHI9ck9wck5HZndFYmVSV2diTkVrcU8laHZZRHBXVWEyUmFUQ0FmdXhGSWxqKWhObEYkazAscD1kSHpiWmFwV0lrNGpVaE4rVXRlOXl0YWc5empmTUhnc3FtbWl6N0FuZFZRPQ==";

        let (port, server) = serve(|stream| {
            stream
                .write_all(b"\"SASL\" \"SCRAM-SHA-256\"\r\nOK\r\n")
                .unwrap();

            let command = format!("AUTHENTICATE \"SCRAM-SHA-256\" \"{CLIENT_FIRST}\"\r\n");
            let mut read = alloc::vec![0; command.len()];
            stream.read_exact(&mut read).unwrap();
            assert_eq!(read, command.as_bytes());
            let challenge = format!("\"{SERVER_FIRST}\"\r\n");
            stream.write_all(challenge.as_bytes()).unwrap();

            let response = format!("\"{CLIENT_FINAL}\"\r\n");
            let mut read = alloc::vec![0; response.len()];
            stream.read_exact(&mut read).unwrap();
            assert_eq!(read, response.as_bytes());

            let signature = format!("v={}", base64.encode([0; 32]));
            let ok = format!("OK (SASL \"{}\")\r\n", base64.encode(signature));
            stream.write_all(ok.as_bytes()).unwrap();
        });

        let creds = SaslScramCreds {
            username: String::from("user"),
            password: String::from("pencil").into(),
            nonce: b"rOprNGfwEbeRWgbNEkqO".to_vec(),
            channel_binding: SaslGs2ChannelBinding::Unsupported,
        };

        let mut client = connect_to(port, None);
        let authenticated = client.authenticate(Sasl::ScramSha256(creds), inline());
        let err = authenticated.unwrap_err();
        assert!(err.is_connection_lost(), "{err:?}");

        let again = client.noop(None);
        drop(client);
        server.join().unwrap();

        assert!(
            matches!(again, Err(ManagesieveClientError::ConnectionLost)),
            "{again:?}"
        );
    }

    /// A final SASL response that is not base64 ends an exchange the
    /// server accepted and the client could not check, whatever the
    /// mechanism: the connection is lost.
    #[test]
    fn a_final_answer_not_decoded_loses_the_connection() {
        let steps = [Write(AUTH_PLAIN), Read(b"OK (SASL \"not base64!!\")\r\n")];
        let mut client = Scripted::new(&steps);

        let err = client.authenticate(plain(), inline()).unwrap_err();
        client.finish();

        assert!(err.is_connection_lost(), "{err:?}");
    }

    /// Which failures leave the stream out of step or end the session,
    /// whichever command they reached, and which leave it between two
    /// responses of a session still open.
    #[test]
    fn the_connection_is_lost_out_of_step_or_closed_only() {
        let noop = |failure| {
            ManagesieveClientError::from(ManagesieveCommandError {
                command: "NOOP",
                failure,
            })
        };
        let send = |err| noop(ManagesieveCommandFailure::Send(err));
        let plain = || ManagesieveAuthenticateError::Plain(SaslPlainError::UnexpectedChallenge);
        let cancel = ManagesieveAuthenticateError::CancelFailed {
            failure: Box::new(plain()),
            cause: ManagesieveCommandSendError::Eof,
        };
        let parse = ManagesieveResponseParseError::UnterminatedQuoted;
        let completion = |status| ManagesieveCompletion {
            status,
            code: None,
            text: None,
        };

        for err in [
            send(ManagesieveCommandSendError::Eof),
            send(ManagesieveCommandSendError::ResponseTooLarge),
            send(ManagesieveCommandSendError::ParseResponse(parse)),
            send(ManagesieveCommandSendError::Net(NetError::TimedOut)),
            ManagesieveClientError::from(cancel),
            ManagesieveClientError::from(ManagesieveAuthenticateError::InvalidChallenge),
            ManagesieveClientError::from(ManagesieveSessionOpenError::from(
                ManagesieveAuthenticateError::Capability(ManagesieveCommandError {
                    command: "CAPABILITY",
                    failure: ManagesieveCommandFailure::Send(ManagesieveCommandSendError::Eof),
                }),
            )),
            ManagesieveClientError::from(ManagesieveStartTlsError::Injection),
            ManagesieveClientError::from(ManagesieveGreetingGetError::Injection),
            ManagesieveClientError::from(ManagesieveSessionOpenError::Net(NetError::Interrupted)),
            ManagesieveClientError::Transport(Box::from("socket gone")),
            ManagesieveClientError::ConnectionLost,
            noop(ManagesieveCommandFailure::Rejected(completion(
                ManagesieveStatus::Bye,
            ))),
            ManagesieveClientError::from(ManagesieveGreetingGetError::Send(
                ManagesieveCommandSendError::Eof,
            )),
            ManagesieveClientError::from(ManagesieveStartTlsError::Send(
                ManagesieveCommandSendError::Eof,
            )),
            ManagesieveClientError::from(ManagesieveRawError::Send(
                ManagesieveCommandSendError::Eof,
            )),
        ] {
            assert!(err.is_connection_lost(), "{err:?}");
        }

        for err in [
            noop(ManagesieveCommandFailure::Rejected(completion(
                ManagesieveStatus::No,
            ))),
            ManagesieveClientError::from(plain()),
            ManagesieveClientError::from(ManagesieveAuthenticateError::UnexpectedOk),
            ManagesieveClientError::from(ManagesieveAuthenticateError::UnsupportedMechanism(
                SaslMechanism::Gssapi,
            )),
            ManagesieveClientError::from(ManagesieveSessionOpenError::StartTlsUnsupported),
            ManagesieveClientError::from(ManagesieveGreetingGetError::Rejected(completion(
                ManagesieveStatus::No,
            ))),
            ManagesieveClientError::from(ManagesieveStartTlsError::Rejected(completion(
                ManagesieveStatus::No,
            ))),
            ManagesieveClientError::from(ManagesieveScriptGetError::MissingScript),
            ManagesieveClientError::from(ManagesieveSessionOpenError::StartTlsOverTls),
            ManagesieveClientError::from(ManagesieveSessionOpenError::StartTlsOverUnix),
            ManagesieveClientError::from(ManagesieveSessionOpenError::CleartextAuth(
                SaslMechanism::Plain,
            )),
            ManagesieveClientError::from(ManagesieveSessionOpenError::UrlMissingHost(
                String::from("sieve:"),
            )),
            ManagesieveClientError::AlpnConflict {
                tls: Vec::new(),
                session: Vec::new(),
            },
        ] {
            assert!(!err.is_connection_lost(), "{err:?}");
        }
    }

    /// Every command with no failure of its own, GETSCRIPT and the
    /// capabilities AUTHENTICATE reads back, each refused with a NO, ended
    /// by a BYE, then failing on its read: the failure names its command,
    /// says each level of its chain once, and loses the connection on the
    /// BYE and on the failed read only.
    #[test]
    fn a_failed_command_names_itself_and_says_each_level_once() {
        const COMMANDS: [&str; 13] = [
            "CAPABILITY",
            "CAPABILITY",
            "LOGOUT",
            "NOOP",
            "UNAUTHENTICATE",
            "HAVESPACE",
            "LISTSCRIPTS",
            "GETSCRIPT",
            "PUTSCRIPT",
            "CHECKSCRIPT",
            "SETACTIVE",
            "DELETESCRIPT",
            "RENAMESCRIPT",
        ];

        let fail = |answer: Step<'static>| {
            let steps = [
                Write(b"CAPABILITY\r\n"),
                answer.clone(),
                Write(AUTH_PLAIN),
                Read(b"OK\r\n"),
                Write(b"CAPABILITY\r\n"),
                answer.clone(),
                Write(b"LOGOUT\r\n"),
                answer.clone(),
                Write(b"NOOP\r\n"),
                answer.clone(),
                Write(b"UNAUTHENTICATE\r\n"),
                answer.clone(),
                Write(b"HAVESPACE \"main\" 1\r\n"),
                answer.clone(),
                Write(b"LISTSCRIPTS\r\n"),
                answer.clone(),
                Write(b"GETSCRIPT \"main\"\r\n"),
                answer.clone(),
                Write(b"PUTSCRIPT \"main\" {1+}\r\n#\r\n"),
                answer.clone(),
                Write(b"CHECKSCRIPT {1+}\r\n#\r\n"),
                answer.clone(),
                Write(b"SETACTIVE \"main\"\r\n"),
                answer.clone(),
                Write(b"DELETESCRIPT \"main\"\r\n"),
                answer.clone(),
                Write(b"RENAMESCRIPT \"main\" \"old\"\r\n"),
                answer,
            ];
            let mut client = Scripted::new(&steps);

            let refresh = ManagesieveAuthenticateOptions {
                ensure_capabilities: true,
                ..inline()
            };

            let errs = [
                client.capability().unwrap_err(),
                client.authenticate(plain(), refresh).unwrap_err(),
                client.logout().unwrap_err(),
                client.noop(None).unwrap_err(),
                client.unauthenticate().unwrap_err(),
                client.have_space("main", 1).unwrap_err(),
                client.script_list().unwrap_err(),
                client.script_get("main").unwrap_err(),
                client.script_put("main", b"#").unwrap_err(),
                client.script_check(b"#").unwrap_err(),
                client.script_activate(Some("main")).unwrap_err(),
                client.script_delete("main").unwrap_err(),
                client.script_rename("main", "old").unwrap_err(),
            ];
            client.finish();

            errs
        };

        let cases: [(Step<'static>, &[&str], bool); 3] = [
            (
                Read(b"NO (ACTIVE) \"in use\"\r\n"),
                &[": NO (ACTIVE) in use"],
                false,
            ),
            (
                Read(b"BYE \"shutting down\"\r\n"),
                &[": BYE shutting down"],
                true,
            ),
            (
                Fail(NetError::TimedOut),
                &[
                    "",
                    "ManageSieve command failed",
                    "Network request timed out",
                ],
                true,
            ),
        ];

        for (answer, levels, lost) in cases {
            for (err, command) in fail(answer).iter().zip(COMMANDS) {
                let mut expected =
                    alloc::vec![format!("ManageSieve {command} failed{}", levels[0])];
                expected.extend(levels[1..].iter().map(ToString::to_string));

                let mut chain = Vec::new();
                let mut level: Option<&dyn Error> = Some(err);

                while let Some(err) = level {
                    chain.push(err.to_string());
                    level = err.source();
                }

                assert_eq!(chain, expected);
                assert_eq!(err.is_connection_lost(), lost, "{err:?}");
            }
        }
    }

    /// The path `starttls` documents: STARTTLS, the upgrade run through
    /// `run` under the same handle, then the capabilities read again over
    /// TLS, as a server sends them, before the next command.
    #[test]
    fn starttls_upgrades_then_reads_the_capabilities_again() {
        let steps = [
            Write(b"STARTTLS\r\n"),
            Read(b"OK\r\n"),
            TlsUpgrade("localhost", &[]),
            Read(b"\"SASL\" \"PLAIN\"\r\nOK\r\n"),
            Write(b"UNAUTHENTICATE\r\n"),
            Read(b"OK\r\n"),
        ];
        let mut client = Scripted::new(&steps);

        client.starttls().unwrap();

        let handle = client.handle();
        client
            .run(async move {
                let upgrade = IO.tls_upgrade(handle, String::from("localhost"), Vec::new());
                upgrade.await.map_err(ManagesieveSessionOpenError::from)
            })
            .unwrap();

        let capabilities = client.greeting().unwrap();
        assert_eq!(capabilities.sasl(), ["PLAIN"]);
        assert!(!capabilities.starttls());

        client.unauthenticate().unwrap();
        client.finish();

        assert!(ManagesieveClientStd::default_alpn().is_empty());
        assert_eq!(ManagesieveClientStd::default_port("sieve"), 4190);
    }

    impl ManagesieveClient for Scripted<'_> {
        fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, ManagesieveClientError>
        where
            F: Future<Output = Result<T, E>>,
            ManagesieveClientError: From<E>,
        {
            Ok(self.pump(coroutine)?)
        }
    }

    /// Every default of the async surface is a `Send` future.
    #[test]
    fn the_async_commands_are_send() {
        struct Never;

        impl ManagesieveClientAsync for Never {
            async fn run<F, T, E>(&mut self, _: F) -> Result<T, ManagesieveClientError>
            where
                F: Future<Output = Result<T, E>> + Send,
                T: Send,
                E: Send,
                ManagesieveClientError: From<E>,
            {
                unreachable!("never run")
            }
        }

        fn send<T: Send>(_: T) {}

        let mut client = Never;
        send(client.script_list());
        send(client.script_put("main", &[]));
        send(client.authenticate(
            Sasl::Anonymous(io_sasl::rfc4505::anonymous::SaslAnonymousCreds { message: None }),
            Default::default(),
        ));
    }

    /// Starts a server running `script` on its first connection, then
    /// checking the client wrote nothing more before closing.
    fn serve(
        script: impl FnOnce(&mut std::net::TcpStream) + Send + 'static,
    ) -> (u16, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            script(&mut stream);

            let mut rest = alloc::vec::Vec::new();
            let _ = stream.read_to_end(&mut rest);
            assert!(
                rest.is_empty(),
                "written after the connection was lost: {}",
                String::from_utf8_lossy(&rest)
            );
        });

        (port, server)
    }

    /// Connects to the server on `port`, without authenticating.
    fn connect_to(port: u16, read_timeout: Option<Duration>) -> ManagesieveClientStd {
        let url = Url::parse(&format!("sieve://127.0.0.1:{port}")).unwrap();
        let opts = ManagesieveClientStdConnectOptions {
            proxy: Proxy::None,
            read_timeout,
            ..Default::default()
        };

        ManagesieveClientStd::connect(&url, opts).unwrap().0
    }

    fn plain() -> Sasl {
        Sasl::Plain(SaslPlainCreds {
            authzid: None,
            authcid: String::from("alice"),
            passwd: String::from("secret").into(),
        })
    }

    fn inline() -> ManagesieveAuthenticateOptions {
        ManagesieveAuthenticateOptions {
            initial_response: true,
            ..Default::default()
        }
    }
}
