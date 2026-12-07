//! # ManageSieve client connect
//!
//! The part of a connect no runtime changes, from the options to the
//! session coroutine: a runtime builds its host from what
//! [`ManagesieveClientConnectOptions::prepare`] returns and pumps the
//! session.

use core::{future::Future, time::Duration};

#[cfg(feature = "scram")]
use alloc::vec::Vec;

use io_free::net::{Handle, NetProfile};
use io_sasl::mechanism::Sasl;
#[cfg(feature = "scram")]
use io_sasl::rfc5802::SaslScramCreds;
use pimalaya_stream::{proxy::Proxy, tls::Tls};
#[cfg(feature = "scram")]
use rand::{RngExt, distr::Alphanumeric, rng};
use url::Url;

use crate::{
    client::{IO, error::ManagesieveClientError},
    session::{
        ManagesieveSessionOpenData, ManagesieveSessionOpenError, ManagesieveSessionOpenOptions,
        ManagesieveSessionTransport, managesieve_session_open,
    },
};

/// How long a read waits for the server, by default: 60 s, what the
/// streams of pimalaya-stream waited before.
///
/// It bounds the connect, the TLS handshake of a connect or an upgrade,
/// and each write to a server not reading as well, as the read, connect
/// and write timeouts of pimalaya-stream's `NetHost`.
pub const MANAGESIEVE_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// The output of [`managesieve_session_open`].
type SessionOpen = Result<(Handle, ManagesieveSessionOpenData), ManagesieveSessionOpenError>;

/// Optional settings of a connect.
///
/// The default uses the TLS backend default, resolves the proxy from
/// the environment, skips authentication, follows the session defaults
/// and waits [`MANAGESIEVE_READ_TIMEOUT`] at most for a read.
#[derive(Clone, Debug)]
pub struct ManagesieveClientConnectOptions {
    /// How the TLS transports are secured, implicit or via STARTTLS
    /// (see [`ManagesieveSessionOpenOptions::starttls`]).
    ///
    /// It carries the rustls/native-tls options; the provider itself is
    /// one the application enabled on pimalaya-stream. Its `rustls.alpn`
    /// stands in for an empty [`ManagesieveSessionOpenOptions::alpn`],
    /// empty by default as ManageSieve has no registered identifier; both
    /// set and different fail with
    /// [`ManagesieveClientError::AlpnConflict`] before connecting.
    pub tls: Tls,
    /// How the TCP and TLS transports reach the server.
    ///
    /// [`Proxy::System`] resolves it from the environment,
    /// [`Proxy::None`] connects directly. A local socket ignores it.
    pub proxy: Proxy,
    /// The SASL mechanism to authenticate with, `None` skipping
    /// authentication, since ManageSieve has no pre-authenticated
    /// greeting to skip it for you.
    ///
    /// SCRAM credentials carrying an empty nonce are given one drawn at
    /// connect time, an empty nonce being no nonce at all as far as RFC
    /// 5802 is concerned; a caller wanting its own passes it in the
    /// credentials.
    pub sasl: Option<Sasl>,
    /// The protocol options handed to [`managesieve_session_open`].
    pub session: ManagesieveSessionOpenOptions,
    /// How long a read waits for the server, `None` waiting for ever.
    ///
    /// A server gone silent mid-response, or a connection a middle-box
    /// dropped, fails the read rather than blocking it, and loses the
    /// connection. It bounds the connect too, through a proxy or not, the
    /// TLS handshake of the connect or of an upgrade, and each write to a
    /// server not reading, as the connect and write timeouts of the host.
    /// Each socket operation has the whole timeout (the TCP connect to
    /// each resolved address, each handshake read or write), not the
    /// connect as a whole. The name resolution and the connect of a
    /// Unix-domain socket wait for ever.
    pub read_timeout: Option<Duration>,
}

impl ManagesieveClientConnectOptions {
    /// Prepares a connect to `url`, before any socket.
    ///
    /// Fails on a profile other than 0, the only one a host built from
    /// these options holds, on an ALPN conflict, or on a URL error.
    pub fn prepare(
        self,
        url: &Url,
    ) -> Result<
        ManagesieveClientConnect<impl Future<Output = SessionOpen> + use<>>,
        ManagesieveClientError,
    > {
        let Self {
            tls,
            proxy,
            sasl,
            mut session,
            read_timeout,
        } = self;

        if session.profile != NetProfile::default() {
            return Err(ManagesieveClientError::ProfileUnsupported(session.profile));
        }

        if session.alpn.is_empty() {
            session.alpn = tls.rustls.alpn.clone();
        } else if !tls.rustls.alpn.is_empty() && tls.rustls.alpn != session.alpn {
            return Err(ManagesieveClientError::AlpnConflict {
                tls: tls.rustls.alpn,
                session: session.alpn,
            });
        }

        let transport = ManagesieveSessionTransport::from_url(url)?;
        let sasl = sasl.map(with_client_nonce);

        let open = async move { managesieve_session_open(IO, &transport, sasl, session).await };

        Ok(ManagesieveClientConnect {
            tls,
            proxy,
            read_timeout,
            open,
        })
    }
}

impl Default for ManagesieveClientConnectOptions {
    fn default() -> Self {
        Self {
            tls: Tls::default(),
            proxy: Proxy::default(),
            sasl: None,
            session: ManagesieveSessionOpenOptions::default(),
            read_timeout: Some(MANAGESIEVE_READ_TIMEOUT),
        }
    }
}

/// What a connect opens: the settings of the host (profile 0), the
/// session.
pub struct ManagesieveClientConnect<F> {
    /// How the TLS transports are secured.
    pub tls: Tls,
    /// How the TCP and TLS transports reach the server.
    pub proxy: Proxy,
    /// The read, connect and write timeout of the host.
    pub read_timeout: Option<Duration>,
    /// The [`managesieve_session_open`] coroutine, giving the handle and
    /// the capabilities.
    pub open: F,
}

/// Draws the SCRAM client nonce a caller left empty.
///
/// RFC 5802 asks for printable ASCII without commas, hence the
/// alphanumeric sample, and at least 18 bytes of randomness. The
/// coroutines take the nonce as an input so they stay free of
/// randomness.
#[cfg(feature = "scram")]
fn with_client_nonce(sasl: Sasl) -> Sasl {
    let nonce = || -> Vec<u8> { rng().sample_iter(Alphanumeric).take(24).collect() };

    match sasl {
        Sasl::ScramSha1(creds) if creds.nonce.is_empty() => Sasl::ScramSha1(SaslScramCreds {
            nonce: nonce(),
            ..creds
        }),
        Sasl::ScramSha256(creds) if creds.nonce.is_empty() => Sasl::ScramSha256(SaslScramCreds {
            nonce: nonce(),
            ..creds
        }),
        Sasl::ScramSha512(creds) if creds.nonce.is_empty() => Sasl::ScramSha512(SaslScramCreds {
            nonce: nonce(),
            ..creds
        }),
        sasl => sasl,
    }
}

/// Stands in when the scram feature is off: no mechanism reads a nonce.
#[cfg(not(feature = "scram"))]
fn with_client_nonce(sasl: Sasl) -> Sasl {
    sasl
}
