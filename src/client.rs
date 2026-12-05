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
//! [`NetHost`]: pimalaya_stream::net::NetHost
//! [`connect`]: ManagesieveClientStd::connect
//! [`greeting`]: ManagesieveClient::greeting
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
    net::{Handle, NetConnect, NetConnectTo, NetRead, NetTlsUpgrade},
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
    send::MAX_RESPONSE,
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
        /// The trait is not dyn-compatible, because [`run`] is generic.
        ///
        /// [`run`]: Self::run
        /// [`handle`]: Self::handle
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
    /// On success the caller upgrades the stream to TLS and calls
    /// [`greeting`](Self::greeting) again, since the server re-issues
    /// its capabilities and the cleartext ones are not to be trusted.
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
pub struct ManagesieveClientStd {
    host: NetHost,
    handle: Handle,
    buffer: ReadBuffer,
    read_timeout: Option<Duration>,
}

impl ManagesieveClient for ManagesieveClientStd {
    fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, ManagesieveClientError>
    where
        F: Future<Output = Result<T, E>>,
        ManagesieveClientError: From<E>,
    {
        let coroutine = pin!(coroutine);
        Ok(self.pump(coroutine)?)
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

    use io_free::net::NetError;
    use pimalaya_stream::proxy::Proxy;
    use url::Url;

    use crate::{client::*, send::ManagesieveCommandSendError};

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

    /// A client built by `connect` runs its commands on the stream its
    /// session opened, the greeting already read.
    #[test]
    fn a_connected_client_runs_its_commands_on_the_opened_handle() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.write_all(b"OK\r\n").unwrap();
            let mut noop = [0; 6];
            stream.read_exact(&mut noop).unwrap();
            assert_eq!(&noop, b"NOOP\r\n");
            stream.write_all(b"OK\r\n").unwrap();
        });

        let url = Url::parse(&format!("sieve://127.0.0.1:{port}")).unwrap();
        let opts = ManagesieveClientStdConnectOptions {
            proxy: Proxy::None,
            ..Default::default()
        };
        let (mut client, _) = ManagesieveClientStd::connect(&url, opts).unwrap();

        assert_eq!(client.handle(), HANDLE);
        client.noop(None).unwrap();
        server.join().unwrap();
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
}
