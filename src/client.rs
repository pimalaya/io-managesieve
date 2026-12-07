//! # ManageSieve client
//!
//! The client traits [`ManagesieveClient`] and [`ManagesieveClientAsync`]
//! (`client`): implement one `run` pumping a coroutine on your transport,
//! inherit every command.
//!
//! [`ManagesieveClientStd`] (`std`) implements them on pimalaya-stream's
//! `NetHost`. Its [`connect`] owns no protocol logic: the ordering, the
//! scheme table and the cleartext-credential policy live in
//! [`managesieve_session_open`], the checks every runtime shares in
//! [`prepare`] (`connect`), so a runtime only pumps. The crate picks no
//! TLS provider: the application enables one on pimalaya-stream.
//!
//! ManageSieve keeps no session context worth caching here: the
//! capabilities are returned by [`greeting`], [`capability`] and
//! [`authenticate`] and consumed by the caller.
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
//!     client::{IO, ManagesieveClient, error::ManagesieveClientError},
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
//! [`ManagesieveClientStd`]: crate::client::std::ManagesieveClientStd
//! [`connect`]: crate::client::std::ManagesieveClientStd::connect
//! [`prepare`]: crate::client::connect::ManagesieveClientConnectOptions::prepare
//! [`greeting`]: ManagesieveClient::greeting
//! [`starttls`]: ManagesieveClient::starttls
//! [`capability`]: ManagesieveClient::capability
//! [`authenticate`]: ManagesieveClient::authenticate
//! [`managesieve_session_open`]: crate::session::managesieve_session_open

#[cfg(feature = "connect")]
#[cfg_attr(docsrs, doc(cfg(feature = "connect")))]
pub mod connect;
pub mod error;
#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub mod std;

use core::future::Future;

use alloc::{string::String, vec::Vec};

use io_free::{io::Io, net::Handle};
use io_sasl::mechanism::Sasl;

use crate::{
    client::error::ManagesieveClientError,
    coroutine::Managesieve,
    rfc5804::{
        authenticate::*, capability::*, checkscript::*, deletescript::*, getscript::*, greeting::*,
        havespace::*, listscripts::*, logout::*, noop::*, putscript::*, raw::*, renamescript::*,
        response::ManagesieveResponse, setactive::*, starttls::*, unauthenticate::*,
    },
};

/// The vocabulary token every client command runs with.
pub const IO: Io<Managesieve> = Io::new();

/// The handle a client runs its commands on by default, the first one a
/// host gives.
pub const HANDLE: Handle = Handle(0);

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
        /// the std client's `connect` does.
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
        /// [`ManagesieveClientStd`]: crate::client::std::ManagesieveClientStd
        pub trait ManagesieveClient {
            /// Runs a coroutine to completion, answering its read and
            /// write requests against the transport.
            ///
            /// The coroutines read with no deadline of their own: a host
            /// sets its own, as the std client does with the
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
            /// sets its own, as the std client does with the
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
    /// ones are not to be trusted. The std client's `connect` does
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
