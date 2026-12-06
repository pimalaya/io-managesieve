//! # ManageSieve client surfaces
//!
//! Two traits and one implementation of them. [`ManagesieveClient`] and
//! [`ManagesieveClientAsync`] carry the command surface: implement one
//! `run` method that pumps a coroutine against your transport, and
//! inherit every command. [`ManagesieveClientStd`] is the opinionated
//! blocking implementation, answering every request with
//! pimalaya-stream's [`NetHost`] on the stream its session opened.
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

use core::{
    fmt,
    future::Future,
    pin::{Pin, pin},
    time::Duration,
};

use alloc::{boxed::Box, string::String, vec::Vec};

use io_free::{
    buffer::ReadBuffer,
    io::Io,
    net::{Handle, NetConnect, NetConnectTo, NetError, NetRead, NetTlsUpgrade},
    pump::{Pump, PumpState},
};
use io_sasl::mechanism::Sasl;
use pimalaya_stream::net::NetHost;
use thiserror::Error;

use crate::{
    coroutine::*,
    rfc5804::{
        authenticate::*, capability::*, checkscript::*, deletescript::*, getscript::*, greeting::*,
        havespace::*, listscripts::*, logout::*, noop::*, putscript::*, raw::*, renamescript::*,
        response::ManagesieveResponse, setactive::*, starttls::*, unauthenticate::*,
    },
    send::{MAX_RESPONSE, ManagesieveCommandSendError},
    session::*,
};

mod connect;

#[doc(inline)]
pub use connect::ManagesieveClientStdConnectOptions;

/// Errors returned by the client surfaces.
#[derive(Debug, Error)]
pub enum ManagesieveClientError {
    /// The greeting coroutine failed.
    #[error(transparent)]
    Greeting(#[from] ManagesieveGreetingGetError),
    /// The CAPABILITY coroutine failed.
    #[error(transparent)]
    Capability(#[from] ManagesieveCapabilityGetError),
    /// The STARTTLS coroutine failed.
    #[error(transparent)]
    StartTls(#[from] ManagesieveStartTlsError),
    /// The AUTHENTICATE coroutine failed.
    #[error(transparent)]
    Authenticate(#[from] ManagesieveAuthenticateError),
    /// The LOGOUT coroutine failed.
    #[error(transparent)]
    Logout(#[from] ManagesieveLogoutError),
    /// The NOOP coroutine failed.
    #[error(transparent)]
    Noop(#[from] ManagesieveNoopError),
    /// The UNAUTHENTICATE coroutine failed.
    #[error(transparent)]
    Unauthenticate(#[from] ManagesieveUnauthenticateError),
    /// The HAVESPACE coroutine failed.
    #[error(transparent)]
    HaveSpace(#[from] ManagesieveHaveSpaceError),
    /// The LISTSCRIPTS coroutine failed.
    #[error(transparent)]
    ScriptList(#[from] ManagesieveScriptListError),
    /// The GETSCRIPT coroutine failed.
    #[error(transparent)]
    ScriptGet(#[from] ManagesieveScriptGetError),
    /// The PUTSCRIPT coroutine failed.
    #[error(transparent)]
    ScriptPut(#[from] ManagesieveScriptPutError),
    /// The CHECKSCRIPT coroutine failed.
    #[error(transparent)]
    ScriptCheck(#[from] ManagesieveScriptCheckError),
    /// The SETACTIVE coroutine failed.
    #[error(transparent)]
    ScriptActivate(#[from] ManagesieveScriptActivateError),
    /// The DELETESCRIPT coroutine failed.
    #[error(transparent)]
    ScriptDelete(#[from] ManagesieveScriptDeleteError),
    /// The RENAMESCRIPT coroutine failed.
    #[error(transparent)]
    ScriptRename(#[from] ManagesieveScriptRenameError),
    /// The raw passthrough coroutine failed.
    #[error(transparent)]
    Raw(#[from] ManagesieveRawError),
    /// The session-opening coroutine failed.
    #[error(transparent)]
    SessionOpen(#[from] ManagesieveSessionOpenError),
    /// The ALPN protocols of the TLS options and of the session options
    /// differ, so [`ManagesieveClientStd::connect`] cannot tell which to
    /// offer.
    #[error("ManageSieve ALPN conflict: TLS options offer {tls:?}, session options {session:?}")]
    AlpnConflict {
        /// The ALPN protocols of the TLS options.
        tls: Vec<String>,
        /// The ALPN protocols of the session options.
        session: Vec<String>,
    },
    /// The implementor's own transport failed.
    ///
    /// [`ManagesieveClientStd`] reports its network failures through the
    /// coroutine errors; this variant exists for implementors whose
    /// failures are something else, such as a JNI upcall or a
    /// runtime-specific socket error.
    #[error(transparent)]
    Transport(Box<dyn core::error::Error + Send + Sync>),
    /// An earlier command lost the connection (see
    /// [`is_connection_lost`](Self::is_connection_lost)), so this one
    /// was refused unwritten: what is left of a response on the stream
    /// would answer it.
    #[error("ManageSieve connection lost: reconnect before sending a command")]
    ConnectionLost,
}

impl ManagesieveClientError {
    /// Whether the command left the stream out of step with the server,
    /// so that no command may run on it again.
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
    /// A NO or a BYE read whole loses nothing, and neither does a refusal
    /// before any write; a BYE closes the session, and the next command
    /// fails on the end of the stream.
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

        matches!(
            self,
            Self::ConnectionLost
                | Self::Transport(_)
                | Self::Greeting(Greeting::Injection)
                | Self::StartTls(StartTls::Injection)
                | Self::Authenticate(Auth::InvalidChallenge)
                | Self::SessionOpen(
                    Session::Greeting(Greeting::Injection)
                        | Session::StartTls(StartTls::Injection)
                        | Session::Authenticate(Auth::InvalidChallenge)
                )
        )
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
        /// answer the next command. An implementation of [`run`] on its own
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
        /// the connection, as [`ManagesieveClient`] says.
        ///
        /// [`run`]: Self::run
        pub trait ManagesieveClientAsync: Send {
            /// Runs a coroutine to completion, answering its read and
            /// write requests against the transport.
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
    fn noop(tag: Option<String>) -> Option<String> {
        managesieve_noop(IO, handle, tag.as_deref())
    }

    /// `UNAUTHENTICATE` (RFC 5804 §2.14.1).
    fn unauthenticate() -> () {
        managesieve_unauthenticate(IO, handle)
    }

    /// `HAVESPACE` (RFC 5804 §2.5), asking whether a script would fit.
    fn have_space(name: String, size: u32) -> () {
        managesieve_have_space(IO, handle, &name, size)
    }

    /// `LISTSCRIPTS` (RFC 5804 §2.7).
    fn list_scripts() -> Vec<ManagesieveScript> {
        managesieve_script_list(IO, handle)
    }

    /// `GETSCRIPT` (RFC 5804 §2.9), returning the script bytes.
    fn get_script(name: String) -> Vec<u8> {
        managesieve_script_get(IO, handle, &name)
    }

    /// `PUTSCRIPT` (RFC 5804 §2.6), returning the warning text the
    /// server attached to an accepted script, if any.
    fn put_script(name: String, script: Vec<u8>) -> Option<String> {
        managesieve_script_put(IO, handle, &name, &script)
    }

    /// `CHECKSCRIPT` (RFC 5804 §2.12), returning the warning text the
    /// server attached to a valid script, if any.
    fn check_script(script: Vec<u8>) -> Option<String> {
        managesieve_script_check(IO, handle, &script)
    }

    /// `SETACTIVE` (RFC 5804 §2.8), [`None`] deactivating whichever
    /// script is active.
    fn activate_script(name: Option<String>) -> () {
        managesieve_script_activate(IO, handle, name.as_deref())
    }

    /// `DELETESCRIPT` (RFC 5804 §2.10).
    fn delete_script(name: String) -> () {
        managesieve_script_delete(IO, handle, &name)
    }

    /// `RENAMESCRIPT` (RFC 5804 §2.11).
    fn rename_script(name: String, new_name: String) -> () {
        managesieve_script_rename(IO, handle, &name, &new_name)
    }

    /// Sends an arbitrary command and returns its response verbatim,
    /// rejections included.
    ///
    /// The CRLF is added when the caller left it out. A command
    /// carrying a literal is passed whole, marker and octets together.
    fn raw(command: Vec<u8>) -> ManagesieveResponse {
        managesieve_raw(IO, handle, &command)
    }
}

/// How long a read of [`ManagesieveClientStd`] waits for the server, by
/// default: 60 s, what the streams of pimalaya-stream waited before.
///
/// It bounds the connect, the TLS handshake of a connect or an upgrade,
/// and each write to a server not reading as well, as the connect and
/// write timeouts of pimalaya-stream's [`NetHost`].
pub const MANAGESIEVE_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// The capacity the read buffer of [`ManagesieveClientStd`] starts with.
const READ_BUFFER_SIZE: usize = 16 * 1024;

/// The most the read buffer of [`ManagesieveClientStd`] grows to: past
/// the largest response a command reads, so that a response too long
/// fails in its coroutine, with [`ResponseTooLarge`], before the buffer is
/// full.
///
/// [`ResponseTooLarge`]: crate::send::ManagesieveCommandSendError::ResponseTooLarge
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
/// on the stream would answer it. A new client from
/// [`connect`](Self::connect) reconnects.
pub struct ManagesieveClientStd {
    host: NetHost,
    handle: Handle,
    buffer: ReadBuffer,
    read_timeout: Option<Duration>,
    lost: bool,
}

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

impl ManagesieveClientStd {
    /// Builds a client running its commands on `handle` of `host`.
    fn with_host(host: NetHost, handle: Handle) -> Self {
        Self {
            host,
            handle,
            buffer: ReadBuffer::new(READ_BUFFER_SIZE, READ_BUFFER_LIMIT),
            read_timeout: Some(MANAGESIEVE_READ_TIMEOUT),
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

    /// Runs a coroutine over [`Managesieve`] to completion, each request
    /// answered by the host, a read waiting the client's read timeout at
    /// most when it asked none.
    ///
    /// The coroutine comes behind a trait object, so this loop compiles
    /// once per output type, not once per command.
    fn pump<O>(&mut self, coroutine: Pin<&mut dyn Future<Output = O>>) -> O {
        let Self {
            host,
            buffer,
            read_timeout,
            ..
        } = self;
        let read_timeout = *read_timeout;
        let mut pump = Pump::<Managesieve, _, _>::new(coroutine, buffer);

        loop {
            match pump.resume() {
                PumpState::Yielded {
                    request,
                    mut answer,
                } => match request {
                    ManagesieveYield::Connect(NetConnectTo { endpoint, profile }) => {
                        match host.connect(endpoint, profile) {
                            Ok(handle) => answer.reply(ManagesieveOutput::Connect(Ok(handle))),
                            Err(err) => answer.fail::<NetConnect>(err),
                        }
                    }
                    ManagesieveYield::TlsUpgrade((handle, name, alpn)) => {
                        match host.tls_upgrade(handle, &name, alpn) {
                            Ok(()) => answer.reply(ManagesieveOutput::TlsUpgrade(Ok(()))),
                            Err(err) => answer.fail::<NetTlsUpgrade>(err),
                        }
                    }
                    ManagesieveYield::Read((handle, timeout)) => {
                        let read = match answer.spare(handle) {
                            Ok(spare) => host.read(handle, spare, timeout.or(read_timeout)),
                            Err(err) => Err(err.into()),
                        };

                        match read {
                            Ok(n) => answer.filled(handle, n),
                            Err(err) => answer.fail::<NetRead>(err),
                        }
                    }
                    ManagesieveYield::Write((handle, bytes)) => {
                        let written = host.write(handle, &bytes);
                        answer.reply(ManagesieveOutput::Write(written));
                    }
                },
                PumpState::Complete(output) => break output,
            }
        }
    }
}

impl fmt::Debug for ManagesieveClientStd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagesieveClientStd")
            .field("handle", &self.handle)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
        time::Instant,
    };

    use alloc::format;

    use io_free::net::{NetEndpoint, NetError};
    use io_sasl::{
        mechanism::SaslMechanism,
        rfc4616::plain::{SaslPlainCreds, SaslPlainError},
    };
    use pimalaya_stream::proxy::Proxy;
    use url::Url;

    use crate::{
        client::*,
        coroutine::script::{Scripted, Step::*},
        rfc5804::response::{
            ManagesieveCompletion, ManagesieveResponseParseError, ManagesieveStatus,
        },
        send::ManagesieveCommandSendError,
    };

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
                ManagesieveClientError::Noop(ManagesieveNoopError::Send(
                    ManagesieveCommandSendError::Net(NetError::TimedOut)
                ))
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
            let put = client.put_script(String::from("big"), alloc::vec![b'#'; 64 << 20]);
            let _ = tx.send((put.map(|_| ()), client.noop(None).map(|_| ())));
        });

        let res = rx.recv_timeout(Duration::from_secs(2));
        let (put, next) = res.expect("PUTSCRIPT still writing 2 s after a 200 ms deadline");
        let err = put.unwrap_err();

        assert!(
            matches!(
                err,
                ManagesieveClientError::ScriptPut(ManagesieveScriptPutError::Send(
                    ManagesieveCommandSendError::Net(NetError::TimedOut)
                ))
            ),
            "{err:?}"
        );
        assert!(
            matches!(next, Err(ManagesieveClientError::ConnectionLost)),
            "{next:?}"
        );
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
        let err = client.list_scripts().unwrap_err();
        assert!(format!("{err:?}").contains("TimedOut"), "{err:?}");
        assert!(err.is_connection_lost(), "{err:?}");

        let deleted = client.delete_script(String::from("x"));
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
        let err = client.delete_script(String::from("x")).unwrap_err();
        assert!(!err.is_connection_lost(), "{err:?}");

        client.noop(None).unwrap();
        drop(client);
        server.join().unwrap();
    }

    /// Which failures leave the stream out of step, whichever command
    /// they reached, and which leave it between two responses.
    #[test]
    fn the_connection_is_lost_mid_response_only() {
        let send = |err| ManagesieveClientError::from(ManagesieveNoopError::Send(err));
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
                ManagesieveAuthenticateError::Capability(ManagesieveCapabilityGetError::Send(
                    ManagesieveCommandSendError::Eof,
                )),
            )),
            ManagesieveClientError::from(ManagesieveStartTlsError::Injection),
            ManagesieveClientError::from(ManagesieveGreetingGetError::Injection),
            ManagesieveClientError::from(ManagesieveSessionOpenError::Net(NetError::Interrupted)),
            ManagesieveClientError::Transport(Box::from("socket gone")),
            ManagesieveClientError::ConnectionLost,
        ] {
            assert!(err.is_connection_lost(), "{err:?}");
        }

        for err in [
            ManagesieveClientError::from(ManagesieveNoopError::Rejected(completion(
                ManagesieveStatus::No,
            ))),
            ManagesieveClientError::from(ManagesieveNoopError::Rejected(completion(
                ManagesieveStatus::Bye,
            ))),
            ManagesieveClientError::from(plain()),
            ManagesieveClientError::from(ManagesieveAuthenticateError::UnexpectedOk),
            ManagesieveClientError::from(ManagesieveAuthenticateError::UnsupportedMechanism(
                SaslMechanism::Gssapi,
            )),
            ManagesieveClientError::from(ManagesieveSessionOpenError::StartTlsUnsupported),
        ] {
            assert!(!err.is_connection_lost(), "{err:?}");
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
        send(client.list_scripts());
        send(client.put_script(String::from("main"), Vec::new()));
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
}
