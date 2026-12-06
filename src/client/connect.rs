//! End-to-end connect for the std client.
//!
//! It holds [`ManagesieveClientStd::connect`] and the one decision the
//! coroutines cannot make for themselves: drawing a SCRAM client nonce
//! when the caller supplied none.

use core::time::Duration;

#[cfg(feature = "scram")]
use alloc::vec::Vec;

use io_free::net::NetProfile;
use io_sasl::mechanism::Sasl;
#[cfg(feature = "scram")]
use io_sasl::rfc5802::SaslScramCreds;
use pimalaya_stream::{net::NetHost, proxy::Proxy, tls::Tls};
#[cfg(feature = "scram")]
use rand::{RngExt, distr::Alphanumeric, rng};
use url::Url;

use crate::{
    client::{
        HANDLE, IO, MANAGESIEVE_READ_TIMEOUT, ManagesieveClient, ManagesieveClientError,
        ManagesieveClientStd,
    },
    rfc5804::capability::ManagesieveCapabilities,
    session::*,
};

/// Optional settings for [`ManagesieveClientStd::connect`].
///
/// The default uses the TLS backend default, resolves the proxy from
/// the environment, skips authentication, follows the session defaults
/// and waits [`MANAGESIEVE_READ_TIMEOUT`] at most for a read.
#[derive(Clone, Debug)]
pub struct ManagesieveClientStdConnectOptions {
    /// How the TLS transports are secured, implicit or via STARTTLS
    /// (see [`ManagesieveSessionOpenOptions::starttls`]).
    ///
    /// It carries the rustls/native-tls options; the provider itself is
    /// one the application enabled on pimalaya-stream. The session asks
    /// its ALPN protocols from [`ManagesieveSessionOpenOptions::alpn`],
    /// empty by default because ManageSieve has no registered identifier
    /// (see [`ManagesieveClientStd::default_alpn`]); when that list is
    /// empty, the ALPN list of these options (`tls.rustls.alpn`) takes
    /// its place, and when both are set and differ,
    /// [`ManagesieveClientStd::connect`] fails with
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
    /// Defaults to [`MANAGESIEVE_READ_TIMEOUT`], the read timeout of the
    /// client's [`NetHost`]: a server gone silent mid-response, or a
    /// connection a middle-box dropped, fails the read rather than
    /// blocking it, and loses the connection. It bounds the connect too,
    /// through a proxy or not, the TLS handshake of the connect or of an
    /// upgrade, and each write to a server not reading, as the connect and
    /// write timeouts of the host. Each socket operation has the whole
    /// timeout (the TCP connect to each resolved address, each handshake
    /// read or write), not the connect as a whole. The name resolution and
    /// the connect of a Unix-domain socket wait for ever.
    pub read_timeout: Option<Duration>,
}

impl Default for ManagesieveClientStdConnectOptions {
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

impl ManagesieveClientStd {
    /// End-to-end connect: TCP/TLS, greeting, optional STARTTLS with a
    /// second capability read, optional SASL.
    ///
    /// `sieve://` is plain TCP, `sieves://` is implicit TLS and
    /// `unix://` is a local socket reaching a proxy; both network
    /// schemes default to port 4190, which is the only one ManageSieve
    /// registers. `opts.session.starttls = true` is only valid on a TCP
    /// transport.
    ///
    /// Every protocol decision belongs to [`managesieve_session_open`],
    /// including the refusal to send a password over a cleartext
    /// connection; this method builds a [`NetHost`] from the TLS and
    /// proxy options and runs the session through the client's own pump,
    /// which answers its requests with the host. The commands then run on
    /// the handle the session opened. A caller on another runtime pumps
    /// the same coroutine with its own sockets.
    ///
    /// The host holds the TLS and proxy options as network profile 0,
    /// its only one: session options naming another fail with
    /// [`ManagesieveClientError::ProfileUnsupported`] before any
    /// connection.
    ///
    /// Returns the client and the capabilities the server last reported.
    pub fn connect(
        url: &Url,
        opts: ManagesieveClientStdConnectOptions,
    ) -> Result<(Self, ManagesieveCapabilities), ManagesieveClientError> {
        let ManagesieveClientStdConnectOptions {
            tls,
            proxy,
            sasl,
            mut session,
            read_timeout,
        } = opts;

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
        let mut host = NetHost::new(tls, proxy);
        host.set_read_timeout(read_timeout);
        host.set_connect_timeout(read_timeout);
        host.set_write_timeout(read_timeout);
        let mut client = Self::with_host(host, HANDLE);
        let capabilities = client.session_open(&transport, sasl, session)?;

        Ok((client, capabilities))
    }

    /// Opens a session on the host with [`managesieve_session_open`], then
    /// runs the commands on the handle it opened.
    pub(super) fn session_open(
        &mut self,
        transport: &ManagesieveSessionTransport,
        sasl: Option<Sasl>,
        session: ManagesieveSessionOpenOptions,
    ) -> Result<ManagesieveCapabilities, ManagesieveClientError> {
        let open = managesieve_session_open(IO, transport, sasl, session);
        let (handle, data) = self.run(open)?;
        self.handle = handle;

        Ok(data.capabilities)
    }
}

/// Draws the SCRAM client nonce a caller left empty.
///
/// RFC 5802 asks for printable ASCII without commas, hence the
/// alphanumeric sample, and at least 18 bytes of randomness. The
/// coroutines take the nonce as an input so they stay free of
/// randomness; this is where the std client makes that decision.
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
