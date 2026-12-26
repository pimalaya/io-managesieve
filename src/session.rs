//! # Session opening
//!
//! Everything between a bare address and an authenticated ManageSieve
//! session.
//!
//! The handshake is where the protocol knowledge accumulates: which
//! transport a scheme implies, that the greeting carries the
//! capabilities rather than a banner, that STARTTLS is only offered on
//! a cleartext transport, that the capabilities are re-read once TLS is
//! up rather than carried across, and which mechanisms may not travel
//! in the clear. Holding all of that in a host would put it out
//! of reach of every other runtime, so it lives here as a coroutine
//! instead.
//!
//! Unlike a command coroutine, [`managesieve_session_open`] asks
//! transport requests as well as reads and writes: connect this socket,
//! upgrade that one to TLS. Any host answers them with whatever sockets
//! its runtime has, and inherits the ordering for free. It runs
//! [`managesieve_session_connect`], then [`managesieve_session_start`]
//! on the handle the connection gave: a host kept alive after a failed
//! start runs the two itself and closes that handle, as
//! [`ManagesieveRun::managesieve_session_open`] does.
//!
//! [`ManagesieveRun::managesieve_session_open`]: crate::client::ManagesieveRun::managesieve_session_open
//!
//! ManageSieve has no pre-authenticated greeting, so authentication is
//! skipped only when no mechanism is given, which is what a local
//! socket reaching an already-authenticated proxy wants.
//!
//! # Example
//!
//! ```rust,no_run
//! use std::pin::pin;
//!
//! use io_free::{
//!     buffer::ReadBuffer,
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_managesieve::{
//!     coroutine::{Managesieve, ManagesieveYield},
//!     send::MAX_RESPONSE,
//!     session::{
//!         ManagesieveSessionOpenOptions, ManagesieveSessionTransport,
//!         managesieve_session_open,
//!     },
//! };
//! use io_net::NetYield;
//! use io_sasl::rfc4616::plain::SaslPlainCreds;
//!
//! let transport = ManagesieveSessionTransport::Tcp {
//!     host: String::from("localhost"),
//!     port: 4190,
//! };
//!
//! let sasl = SaslPlainCreds {
//!     authzid: None,
//!     authcid: String::from("alice"),
//!     passwd: String::from("secret").into(),
//! };
//!
//! let opts = ManagesieveSessionOpenOptions {
//!     starttls: true,
//!     ..Default::default()
//! };
//!
//! let io = Io::<Managesieve>::new();
//! let session = managesieve_session_open(io, &transport, Some(sasl), opts);
//! let session = pin!(session);
//! let buffer = ReadBuffer::new(4096, 2 * MAX_RESPONSE);
//! let mut pump = Pump::<Managesieve, _, _>::new(session, buffer);
//!
//! let (handle, data) = loop {
//!     match pump.resume() {
//!         PumpState::Yielded { request, answer } => match request {
//!             ManagesieveYield::Net(NetYield::Connect(connect)) => {
//!                 todo!("open {connect:?}, reply its handle")
//!             }
//!             ManagesieveYield::Net(NetYield::TlsUpgrade(_)) => {
//!                 todo!("upgrade the stream")
//!             }
//!             ManagesieveYield::Net(NetYield::Read(_)) => {
//!                 todo!("read into the answer's spare bytes")
//!             }
//!             ManagesieveYield::Net(NetYield::Write(_)) => {
//!                 todo!("write the bytes")
//!             }
//!             ManagesieveYield::Random(_) => {
//!                 todo!("draw the bytes of a SCRAM nonce left empty")
//!             }
//!             ManagesieveYield::Net(_) => {
//!                 unreachable!("the session asks nothing else")
//!             }
//!         },
//!         PumpState::Complete(output) => break output.unwrap(),
//!     }
//! };
//!
//! println!("{handle:?}: {}", data.capabilities);
//! ```

use core::{error::Error, fmt};

#[cfg(feature = "url")]
use alloc::{format, string::ToString};
use alloc::{string::String, vec::Vec};

use io_free::{buffer::Handle, io::Io};
use io_net::{
    NetAsk, NetError,
    connect::{NetEndpoint, NetProfile},
};
use io_sasl::mechanism::{Sasl, SaslMechanism};
use log::debug;
#[cfg(feature = "url")]
use url::{Host, Url};

use crate::{
    coroutine::ManagesieveSessionIo,
    rfc5804::{authenticate::*, capability::ManagesieveCapabilities, greeting::*, starttls::*},
};

/// The port IANA reserved for ManageSieve.
///
/// The specification registers one port and no implicit-TLS twin, so
/// the same number serves `sieve://` and `sieves://` alike.
pub const DEFAULT_PORT: u16 = 4190;

/// Failure causes while opening a ManageSieve session.
#[derive(Debug)]
pub enum ManagesieveSessionOpenError {
    /// STARTTLS was requested on a transport that is already TLS.
    StartTlsOverTls,
    /// STARTTLS was requested on a local socket, which has no host name
    /// for TLS to verify.
    StartTlsOverUnix,
    /// STARTTLS was requested and the server does not offer it.
    ///
    /// Carrying on would open the session in the clear, which is what
    /// asking for STARTTLS says the caller will not accept.
    StartTlsUnsupported,
    /// Credentials that a passive observer could reuse were about to
    /// travel over a cleartext connection.
    ///
    /// PLAIN and LOGIN send the password, OAUTHBEARER and XOAUTH2 send
    /// a bearer token, and RFC 5804 section 5 asks implementations to
    /// carry a configuration where such mechanisms cannot be used
    /// without an encryption layer. That configuration is the default
    /// here; see
    /// [`ManagesieveSessionOpenOptions::allow_cleartext_auth`].
    CleartextAuth(SaslMechanism),
    /// The URL carries no host to connect to; holds its scheme followed by
    /// a colon (`sieve:`).
    #[cfg(feature = "url")]
    UrlMissingHost(String),
    /// The URL scheme is none of sieve, sieves and unix; holds the
    /// scheme, host and port of the URL, then its scheme.
    #[cfg(feature = "url")]
    UrlUnsupportedScheme(String, String),
    /// The greeting coroutine failed.
    Greeting(ManagesieveGreetingGetError),
    /// The STARTTLS coroutine failed.
    StartTls(ManagesieveStartTlsError),
    /// The AUTHENTICATE coroutine failed.
    Authenticate(ManagesieveAuthenticateError),
    /// The host failed to connect, or to upgrade the stream to TLS.
    Net(NetError),
}

impl fmt::Display for ManagesieveSessionOpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StartTlsOverTls => {
                f.write_str("STARTTLS requested on an already-encrypted transport: TLS is active")
            }
            Self::StartTlsOverUnix => {
                f.write_str("STARTTLS requested on a local socket: no host name to verify")
            }
            Self::StartTlsUnsupported => {
                f.write_str("STARTTLS requested and the server does not advertise it")
            }
            Self::CleartextAuth(mechanism) => write!(
                f,
                "{} SASL mechanism refuses to travel over a cleartext connection",
                mechanism.as_str()
            ),
            #[cfg(feature = "url")]
            Self::UrlMissingHost(url) => write!(f, "ManageSieve URL `{url}` has no host"),
            #[cfg(feature = "url")]
            Self::UrlUnsupportedScheme(url, scheme) => write!(
                f,
                "ManageSieve URL `{url}` has unsupported scheme `{scheme}` (expected `sieve`, `sieves` or `unix`)"
            ),
            Self::Greeting(err) => fmt::Display::fmt(err, f),
            Self::StartTls(err) => fmt::Display::fmt(err, f),
            Self::Authenticate(err) => fmt::Display::fmt(err, f),
            Self::Net(_) => f.write_str("ManageSieve session failed"),
        }
    }
}

impl Error for ManagesieveSessionOpenError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Greeting(err) => err.source(),
            Self::StartTls(err) => err.source(),
            Self::Authenticate(err) => err.source(),
            Self::Net(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ManagesieveGreetingGetError> for ManagesieveSessionOpenError {
    fn from(err: ManagesieveGreetingGetError) -> Self {
        Self::Greeting(err)
    }
}

impl From<ManagesieveStartTlsError> for ManagesieveSessionOpenError {
    fn from(err: ManagesieveStartTlsError) -> Self {
        Self::StartTls(err)
    }
}

impl From<ManagesieveAuthenticateError> for ManagesieveSessionOpenError {
    fn from(err: ManagesieveAuthenticateError) -> Self {
        Self::Authenticate(err)
    }
}

impl From<NetError> for ManagesieveSessionOpenError {
    fn from(err: NetError) -> Self {
        Self::Net(err)
    }
}

/// Where and how the connection is opened.
///
/// The scheme table that maps a ManageSieve URL onto one of these
/// variants is protocol knowledge, so it lives here rather than in the
/// transport layer; see `from_url` (`url` feature).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ManagesieveSessionTransport {
    /// Plain TCP, the `sieve://` scheme. Pair it with
    /// [`ManagesieveSessionOpenOptions::starttls`] to reach a TLS
    /// session.
    Tcp {
        /// The server host name.
        host: String,
        /// The server port, conventionally 4190.
        port: u16,
    },
    /// Implicit TLS, the `sieves://` scheme.
    ///
    /// The specification registers no such scheme, STARTTLS being the
    /// upgrade path it defines; the name is this project's, for the
    /// deployments listening for a TLS handshake straight away.
    Tls {
        /// The server host name.
        host: String,
        /// The server port, conventionally 4190 here too.
        port: u16,
    },
    /// A local unix domain socket, the `unix://` scheme, typically a
    /// pre-authenticated socket proxy.
    Unix(String),
}

impl ManagesieveSessionTransport {
    /// Whether the transport protects what travels over it before any
    /// upgrade.
    ///
    /// A local socket counts: it does not cross a network, and the
    /// proxy behind it is what the caller pointed at.
    fn is_protected(&self) -> bool {
        !matches!(self, Self::Tcp { .. })
    }
}

#[cfg(feature = "url")]
impl ManagesieveSessionTransport {
    /// Reads the transport out of a ManageSieve URL.
    ///
    /// `sieve://` is plain TCP, `sieves://` is implicit TLS and
    /// `unix://` is a local socket path; both network schemes default
    /// to port 4190, and an explicit port in the URL wins. An error shows
    /// the scheme, host and port of the URL only, never its userinfo,
    /// path or query, which may hold credentials.
    pub fn from_url(url: &Url) -> Result<Self, ManagesieveSessionOpenError> {
        let scheme = url.scheme();

        if scheme.eq_ignore_ascii_case("unix") {
            return Ok(Self::Unix(String::from(url.path())));
        }

        let host = match url.host() {
            Some(Host::Domain(domain)) => String::from(domain),
            Some(Host::Ipv4(addr)) => addr.to_string(),
            Some(Host::Ipv6(addr)) => addr.to_string(),
            None => {
                let url = url_location(url);
                return Err(ManagesieveSessionOpenError::UrlMissingHost(url));
            }
        };

        let port = url.port().unwrap_or(DEFAULT_PORT);

        if scheme.eq_ignore_ascii_case("sieve") {
            Ok(Self::Tcp { host, port })
        } else if scheme.eq_ignore_ascii_case("sieves") {
            Ok(Self::Tls { host, port })
        } else {
            let scheme = String::from(scheme);
            let url = url_location(url);
            Err(ManagesieveSessionOpenError::UrlUnsupportedScheme(
                url, scheme,
            ))
        }
    }
}

/// The scheme, host and port of `url`, all an error shows of it: its
/// userinfo, path and query may hold credentials.
///
/// A URL with no host shows its scheme only when it is a ManageSieve
/// scheme: a value written without one, `alice:secret@host`, parses with
/// the username as its scheme.
#[cfg(feature = "url")]
fn url_location(url: &Url) -> String {
    let scheme = url.scheme();

    match (url.host_str(), url.port()) {
        (Some(host), Some(port)) => format!("{scheme}://{host}:{port}"),
        (Some(host), None) => format!("{scheme}://{host}"),
        (None, _) if matches!(scheme, "sieve" | "sieves" | "unix") => format!("{scheme}:"),
        (None, _) => String::from("without a `scheme://`"),
    }
}

/// Policy options for [`managesieve_session_open`].
///
/// The default upgrades nothing and refuses to send a reusable
/// credential in the clear, which is what an implicit-TLS transport and
/// a local socket proxy both want unchanged.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ManagesieveSessionOpenOptions {
    /// Whether to upgrade the connection with STARTTLS after the
    /// greeting. Only valid on a cleartext transport, since
    /// [`ManagesieveSessionTransport::Tls`] is already encrypted.
    pub starttls: bool,
    /// Whether a mechanism disclosing a reusable credential may run
    /// over a cleartext connection.
    ///
    /// PLAIN, LOGIN, OAUTHBEARER and XOAUTH2 hand a passive observer
    /// something it can replay, so the session refuses them by default
    /// and RFC 5804 section 5 asks for exactly that configuration.
    /// SCRAM and CRAM-MD5 disclose no password and are unaffected, and
    /// so are ANONYMOUS and EXTERNAL, which send no credential at all.
    pub allow_cleartext_auth: bool,
    /// Lowest SCRAM iteration count to accept, `None` for io-sasl's default.
    pub scram_min_iterations: Option<u32>,
    /// Highest SCRAM iteration count to accept, `None` for io-sasl's default.
    pub scram_max_iterations: Option<u32>,
    /// The application protocols offered through ALPN on the TLS
    /// session, implicit or after STARTTLS, none skipping ALPN (see
    /// [`default_alpn`]).
    pub alpn: Vec<String>,
    /// The network settings the connection opens with, as the
    /// application numbers them; the host maps it to its TLS settings.
    pub profile: NetProfile,
}

/// An opened ManageSieve session.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ManagesieveSessionOpenData {
    /// The capabilities the server last reported: after
    /// authentication when there was one, after the TLS upgrade
    /// otherwise, and the greeting's when neither happened.
    pub capabilities: ManagesieveCapabilities,
}
/// Opens a ManageSieve session: connects as `transport` says, then
/// starts the session on that connection (see
/// [`managesieve_session_start`]).
///
/// It runs [`managesieve_session_connect`] then
/// [`managesieve_session_start`]. A failure after the connection leaves
/// its handle with the host: a host kept alive after the failure runs the
/// two itself and closes it.
pub async fn managesieve_session_open<V: ManagesieveSessionIo>(
    io: Io<V>,
    transport: &ManagesieveSessionTransport,
    sasl: Option<impl Into<Sasl>>,
    opts: ManagesieveSessionOpenOptions,
) -> Result<(Handle, ManagesieveSessionOpenData), ManagesieveSessionOpenError> {
    let handle = managesieve_session_connect(io, transport, &opts).await?;
    let data = managesieve_session_start(io, handle, transport, sasl, opts).await?;

    Ok((handle, data))
}

/// Opens the connection `transport` names, with the network profile and
/// the ALPN protocols of `opts`, returning its handle.
///
/// Fails before connecting when `opts.starttls` is asked on a transport
/// that cannot upgrade.
pub async fn managesieve_session_connect<V: ManagesieveSessionIo>(
    io: Io<V>,
    transport: &ManagesieveSessionTransport,
    opts: &ManagesieveSessionOpenOptions,
) -> Result<Handle, ManagesieveSessionOpenError> {
    starttls_host(transport, opts)?;

    let endpoint = match transport {
        ManagesieveSessionTransport::Tcp { host, port } => NetEndpoint::Tcp {
            host: host.clone(),
            port: *port,
        },
        ManagesieveSessionTransport::Tls { host, port } => NetEndpoint::Tls {
            host: host.clone(),
            port: *port,
            alpn: opts.alpn.clone(),
        },
        ManagesieveSessionTransport::Unix(path) => NetEndpoint::Unix(path.clone()),
    };

    debug!("open connection");
    Ok(io.connect(endpoint, opts.profile).await?)
}

/// Starts the session on the connection `handle`: the greeting, the
/// STARTTLS upgrade and the capabilities re-read over TLS when
/// `opts.starttls`, then authentication with `sasl`.
///
/// RFC 5804 section 2.2 invalidates the capabilities read before the
/// upgrade and has the server send a fresh set over TLS, which is the
/// same response the greeting reads. STARTTLS against a server not
/// advertising it fails rather than carrying on in the clear, and bytes
/// past its OK refuse the upgrade before the host sees it.
///
/// `sasl` of `None` stops before authenticating, which is what a
/// pre-authenticated socket proxy wants. The initial response goes
/// inline: RFC 5804 section 2.1 carries one unconditionally, unlike IMAP
/// where a capability gates it, so there is no server this costs a round
/// trip against. A caller wanting the conservative flow runs
/// [`managesieve_authenticate`] itself.
pub async fn managesieve_session_start<V: ManagesieveSessionIo>(
    io: Io<V>,
    handle: Handle,
    transport: &ManagesieveSessionTransport,
    sasl: Option<impl Into<Sasl>>,
    opts: ManagesieveSessionOpenOptions,
) -> Result<ManagesieveSessionOpenData, ManagesieveSessionOpenError> {
    let starttls = starttls_host(transport, &opts)?;

    let mut capabilities = managesieve_greeting_get(io, handle).await?;
    let upgraded = starttls.is_some();

    if let Some(host) = starttls {
        if !capabilities.starttls() {
            return Err(ManagesieveSessionOpenError::StartTlsUnsupported);
        }

        managesieve_start_tls(io, handle).await?;

        debug!("upgrade connection to tls");
        io.tls_upgrade(handle, host.clone(), opts.alpn.clone())
            .await?;

        debug!("read greeting over tls");
        capabilities = managesieve_greeting_get(io, handle).await?;
    }

    let Some(sasl) = sasl else {
        return Ok(ManagesieveSessionOpenData { capabilities });
    };

    let sasl = sasl.into();
    let mechanism = sasl.mechanism();
    let protected = upgraded || transport.is_protected();

    if !protected && !opts.allow_cleartext_auth && discloses_credential(mechanism) {
        return Err(ManagesieveSessionOpenError::CleartextAuth(mechanism));
    }

    let auth_opts = ManagesieveAuthenticateOptions {
        initial_response: true,
        ensure_capabilities: true,
        scram_min_iterations: opts.scram_min_iterations,
        scram_max_iterations: opts.scram_max_iterations,
    };

    debug!("authenticate with {}", mechanism.as_str());
    let capabilities = managesieve_authenticate(io, handle, sasl, auth_opts).await?;

    Ok(ManagesieveSessionOpenData { capabilities })
}

/// The host name to upgrade the connection with STARTTLS, when asked.
fn starttls_host<'a>(
    transport: &'a ManagesieveSessionTransport,
    opts: &ManagesieveSessionOpenOptions,
) -> Result<Option<&'a String>, ManagesieveSessionOpenError> {
    match transport {
        ManagesieveSessionTransport::Tcp { host, .. } if opts.starttls => Ok(Some(host)),
        ManagesieveSessionTransport::Tls { .. } if opts.starttls => {
            Err(ManagesieveSessionOpenError::StartTlsOverTls)
        }
        ManagesieveSessionTransport::Unix(_) if opts.starttls => {
            Err(ManagesieveSessionOpenError::StartTlsOverUnix)
        }
        _ => Ok(None),
    }
}

/// Default ALPN protocol identifiers offered for a ManageSieve TLS
/// handshake.
///
/// The list is empty on purpose: no ALPN identifier is registered for
/// ManageSieve, and offering an invented one gets the handshake refused
/// by a server that checks. Callers whose server wants a private
/// identifier set it themselves.
pub fn default_alpn() -> Vec<String> {
    Vec::new()
}

/// The default ManageSieve port, 4190 whatever the scheme.
pub fn default_port(_scheme: &str) -> u16 {
    DEFAULT_PORT
}

/// Whether a mechanism hands a passive observer something it can
/// replay.
///
/// PLAIN and LOGIN send the password itself, and the two OAuth
/// mechanisms send a bearer token, which is a password with an expiry.
/// The rest either prove a secret without disclosing it or carry no
/// credential at all.
fn discloses_credential(mechanism: SaslMechanism) -> bool {
    matches!(
        mechanism,
        SaslMechanism::Plain
            | SaslMechanism::Login
            | SaslMechanism::OAuthBearer
            | SaslMechanism::XOAuth2
    )
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "url")]
    use alloc::{format, string::ToString};

    #[cfg(feature = "url")]
    use url::Url;

    use crate::session::*;

    #[cfg(feature = "url")]
    #[test]
    fn urls_map_onto_transports() {
        let url = Url::parse("sieve://example.org").unwrap();
        let expected = ManagesieveSessionTransport::Tcp {
            host: "example.org".to_string(),
            port: 4190,
        };
        assert_eq!(
            ManagesieveSessionTransport::from_url(&url).unwrap(),
            expected
        );

        let url = Url::parse("sieves://example.org:5190").unwrap();
        let expected = ManagesieveSessionTransport::Tls {
            host: "example.org".to_string(),
            port: 5190,
        };
        assert_eq!(
            ManagesieveSessionTransport::from_url(&url).unwrap(),
            expected
        );

        let url = Url::parse("unix:///run/sieve.sock").unwrap();
        let expected = ManagesieveSessionTransport::Unix("/run/sieve.sock".to_string());
        assert_eq!(
            ManagesieveSessionTransport::from_url(&url).unwrap(),
            expected
        );

        let url = Url::parse("http://example.org").unwrap();
        let err = ManagesieveSessionTransport::from_url(&url).unwrap_err();
        assert!(matches!(
            err,
            ManagesieveSessionOpenError::UrlUnsupportedScheme(_, _)
        ));

        let url = Url::parse("sieve://").unwrap();
        let err = ManagesieveSessionTransport::from_url(&url).unwrap_err();
        assert!(matches!(
            err,
            ManagesieveSessionOpenError::UrlMissingHost(_)
        ));
    }

    #[cfg(feature = "url")]
    #[test]
    fn url_errors_show_scheme_host_and_port_only() {
        let url = Url::parse("https://alice:hunter2@example.org:8443/sieve?token=abc").unwrap();
        let err = ManagesieveSessionTransport::from_url(&url).unwrap_err();
        assert_eq!(
            "ManageSieve URL `https://example.org:8443` has unsupported scheme `https` \
             (expected `sieve`, `sieves` or `unix`)",
            err.to_string()
        );

        let url = Url::parse("sieve:alice:hunter2").unwrap();
        let err = ManagesieveSessionTransport::from_url(&url).unwrap_err();
        assert_eq!("ManageSieve URL `sieve:` has no host", err.to_string());

        let url = Url::parse("alice:hunter2@example.org").unwrap();
        let err = ManagesieveSessionTransport::from_url(&url).unwrap_err();
        let shown = format!("{err} {err:?}");
        assert!(!shown.contains("alice"), "{shown}");
        assert!(!shown.contains("hunter2"), "{shown}");
    }

    #[cfg(feature = "url")]
    #[test]
    fn an_ipv6_url_host_loses_its_brackets() {
        let url = Url::parse("sieves://[2001:db8::25]:5190").unwrap();
        let expected = ManagesieveSessionTransport::Tls {
            host: "2001:db8::25".to_string(),
            port: 5190,
        };
        assert_eq!(
            ManagesieveSessionTransport::from_url(&url).unwrap(),
            expected
        );

        let url = Url::parse("sieve://192.0.2.25").unwrap();
        let expected = ManagesieveSessionTransport::Tcp {
            host: "192.0.2.25".to_string(),
            port: 4190,
        };
        assert_eq!(
            ManagesieveSessionTransport::from_url(&url).unwrap(),
            expected
        );
    }

    #[test]
    fn the_default_port_ignores_the_scheme_and_alpn_stays_empty() {
        assert_eq!(default_port("sieve"), 4190);
        assert_eq!(default_port("sieves"), 4190);
        assert!(default_alpn().is_empty());
    }
}
