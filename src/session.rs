//! Session opening: everything between a bare address and an
//! authenticated ManageSieve session.
//!
//! The handshake is where the protocol knowledge accumulates: which
//! transport a scheme implies, that the greeting carries the
//! capabilities rather than a banner, that STARTTLS is only offered on
//! a cleartext transport, that the capabilities are re-read once TLS is
//! up rather than carried across, and which mechanisms may not travel
//! in the clear. Holding all of that in a std client would put it out
//! of reach of every other runtime, so it lives here as a coroutine
//! instead.
//!
//! Unlike a command coroutine, [`managesieve_session_open`] asks
//! transport requests as well as reads and writes: connect this socket,
//! upgrade that one to TLS. Any host answers them with whatever sockets
//! its runtime has, and inherits the ordering for free. It runs
//! [`managesieve_session_connect`], then [`managesieve_session_start`]
//! on the handle the connection gave: a host kept alive after a failed
//! start runs the two itself and closes that handle.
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
//!     net::NetYield,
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
//!             ManagesieveYield::Net(NetYield::Close(_)) => {
//!                 todo!("close the stream")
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

use io_free::{
    io::Io,
    net::{Handle, NetEndpoint, NetError, NetProfile},
};
use io_sasl::mechanism::{Sasl, SaslMechanism};
#[cfg(feature = "scram")]
use io_sasl::rfc5802::SaslScramOptions;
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
/// transport layer; see [`ManagesieveSessionTransport::from_url`].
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
    /// The bounds on the iteration count a SCRAM server may announce.
    #[cfg(feature = "scram")]
    pub scram: SaslScramOptions,
    /// The application protocols offered through ALPN on the TLS
    /// session, implicit or after STARTTLS, none skipping ALPN (see
    /// [`default_alpn`]).
    pub alpn: Vec<String>,
    /// The network settings the connection opens with, as the
    /// application numbers them; the host maps it to its TLS and proxy.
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
        #[cfg(feature = "scram")]
        scram: opts.scram,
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
    use alloc::{string::ToString, vec, vec::Vec};

    use io_free::{
        io::Io,
        net::{NetEndpoint, NetProfile},
    };
    use io_sasl::{
        login::SaslLoginCreds, rfc4505::anonymous::SaslAnonymousCreds,
        rfc4616::plain::SaslPlainCreds, rfc7628::oauthbearer::SaslOauthbearerCreds,
        xoauth2::SaslXoauth2Creds,
    };
    use secrecy::SecretString;

    use crate::{
        coroutine::{
            Managesieve,
            script::{HANDLE, Step::*, run, script},
        },
        session::*,
    };

    const IO: Io<Managesieve> = Io::new();

    const AUTH_PLAIN: &[u8] = b"AUTHENTICATE \"PLAIN\" \"AGFsaWNlAHNlY3JldA==\"\r\n";

    #[test]
    fn tcp_transport_yields_tcp_connect_then_reads_the_greeting() {
        let steps = [
            Connect(tcp_endpoint()),
            Read(b"\"IMPLEMENTATION\" \"Example1\"\r\n\"VERSION\" \"1.0\"\r\nOK\r\n"),
        ];
        let (handle, data) = script(open(tcp(), None, Default::default()), &steps).unwrap();

        assert_eq!(handle, HANDLE);
        assert_eq!(data.capabilities.version().unwrap(), "1.0");
    }

    #[test]
    fn unix_transport_yields_unix_connect() {
        let transport = ManagesieveSessionTransport::Unix("/run/sieve.sock".to_string());
        let steps = [
            Connect(NetEndpoint::Unix("/run/sieve.sock".to_string())),
            Read(b"OK\r\n"),
        ];

        script(open(transport, None, Default::default()), &steps).unwrap();
    }

    #[test]
    fn starttls_over_tls_fails_before_opening_a_socket() {
        let transport = ManagesieveSessionTransport::Tls {
            host: "localhost".to_string(),
            port: 4190,
        };
        let err = script(open(transport, None, starttls()), &[]).unwrap_err();

        assert!(matches!(err, ManagesieveSessionOpenError::StartTlsOverTls));
    }

    #[test]
    fn starttls_over_a_local_socket_fails_before_opening_a_socket() {
        let transport = ManagesieveSessionTransport::Unix("/run/sieve.sock".to_string());
        let err = script(open(transport, None, starttls()), &[]).unwrap_err();

        assert!(matches!(err, ManagesieveSessionOpenError::StartTlsOverUnix));
    }

    #[test]
    fn starttls_against_a_server_without_it_refuses_the_session() {
        let steps = [
            Connect(tcp_endpoint()),
            Read(b"\"SIEVE\" \"fileinto\"\r\nOK\r\n"),
        ];
        let err = script(open(tcp(), None, starttls()), &steps).unwrap_err();

        assert!(matches!(
            err,
            ManagesieveSessionOpenError::StartTlsUnsupported
        ));
    }

    /// The caller swaps in the TLS stream; the server then re-issues its
    /// capabilities rather than the client trusting the cleartext ones.
    #[test]
    fn starttls_reaches_the_upgrade_then_reads_the_new_capabilities() {
        let steps = [
            Connect(tcp_endpoint()),
            Read(b"\"STARTTLS\"\r\nOK\r\n"),
            Write(b"STARTTLS\r\n"),
            Read(b"OK\r\n"),
            TlsUpgrade("localhost", &[]),
            Read(b"\"SASL\" \"PLAIN\"\r\nOK\r\n"),
        ];
        let (_, data) = script(open(tcp(), None, starttls()), &steps).unwrap();

        assert_eq!(data.capabilities.sasl(), ["PLAIN"]);
        assert!(!data.capabilities.starttls());
    }

    /// The upgrade offers the ALPN protocols of the options, and the
    /// connection opens with their network profile.
    #[test]
    fn the_session_connects_with_its_profile_and_alpn() {
        let opts = ManagesieveSessionOpenOptions {
            starttls: true,
            alpn: vec!["sieve".to_string()],
            profile: NetProfile(3),
            ..Default::default()
        };
        let steps = [
            ConnectWith(tcp_endpoint(), NetProfile(3)),
            Read(b"\"STARTTLS\"\r\nOK\r\n"),
            Write(b"STARTTLS\r\n"),
            Read(b"OK\r\n"),
            TlsUpgrade("localhost", &["sieve"]),
            Read(b"OK\r\n"),
        ];
        script(open(tcp(), None, opts), &steps).unwrap();

        let transport = ManagesieveSessionTransport::Tls {
            host: "localhost".to_string(),
            port: 4190,
        };
        let opts = ManagesieveSessionOpenOptions {
            alpn: vec!["sieve".to_string()],
            ..Default::default()
        };
        let endpoint = NetEndpoint::Tls {
            host: "localhost".to_string(),
            port: 4190,
            alpn: vec!["sieve".to_string()],
        };
        let steps = [Connect(endpoint), Read(b"OK\r\n")];
        script(open(transport, None, opts), &steps).unwrap();
    }

    /// Bytes injected behind the OK of STARTTLS refuse the upgrade before
    /// the host is asked for it, and stay unread.
    #[test]
    fn bytes_past_the_starttls_ok_refuse_the_upgrade() {
        let steps = [
            Connect(tcp_endpoint()),
            Read(b"\"STARTTLS\"\r\nOK\r\n"),
            Write(b"STARTTLS\r\n"),
            Read(b"OK\r\nAUTHENTICATE \"PLAIN\"\r\n"),
        ];
        let run = run(open(tcp(), None, starttls()), &steps);

        assert!(matches!(
            run.output,
            Err(ManagesieveSessionOpenError::StartTls(
                ManagesieveStartTlsError::Injection
            ))
        ));
        assert_eq!(run.unread, b"AUTHENTICATE \"PLAIN\"\r\n");
    }

    #[test]
    fn plain_over_cleartext_is_refused_and_allowed_on_demand() {
        let steps = [
            Connect(tcp_endpoint()),
            Read(b"\"SASL\" \"PLAIN\"\r\nOK\r\n"),
        ];
        let err = script(open(tcp(), Some(plain()), Default::default()), &steps).unwrap_err();

        assert!(matches!(
            err,
            ManagesieveSessionOpenError::CleartextAuth(SaslMechanism::Plain)
        ));

        let opts = ManagesieveSessionOpenOptions {
            allow_cleartext_auth: true,
            ..Default::default()
        };
        let steps = [
            Connect(tcp_endpoint()),
            Read(b"\"SASL\" \"PLAIN\"\r\nOK\r\n"),
            Write(AUTH_PLAIN),
            Read(b"OK\r\n"),
            Write(b"CAPABILITY\r\n"),
            Read(b"OK\r\n"),
        ];
        script(open(tcp(), Some(plain()), opts), &steps).unwrap();
    }

    #[test]
    fn every_mechanism_disclosing_a_credential_is_refused_over_cleartext() {
        let replayable: Vec<Sasl> = vec![
            plain(),
            SaslLoginCreds {
                username: "alice".to_string(),
                password: SecretString::from("secret"),
            }
            .into(),
            SaslOauthbearerCreds {
                username: "alice".to_string(),
                host: "localhost".to_string(),
                port: 4190,
                token: SecretString::from("vF9dft4qmT"),
            }
            .into(),
            SaslXoauth2Creds {
                username: "alice".to_string(),
                token: SecretString::from("vF9dft4qmT"),
            }
            .into(),
        ];

        for sasl in replayable {
            let mechanism = sasl.mechanism();
            let steps = [Connect(tcp_endpoint()), Read(b"OK\r\n")];
            let err = script(open(tcp(), Some(sasl), Default::default()), &steps).unwrap_err();

            assert!(
                matches!(err, ManagesieveSessionOpenError::CleartextAuth(refused) if refused == mechanism),
                "expected CleartextAuth for {mechanism:?}, got {err:?}"
            );
        }

        let anonymous: Sasl = SaslAnonymousCreds { message: None }.into();
        let steps = [
            Connect(tcp_endpoint()),
            Read(b"OK\r\n"),
            Write(b"AUTHENTICATE \"ANONYMOUS\" \"\"\r\n"),
            Read(b"OK\r\n"),
            Write(b"CAPABILITY\r\n"),
            Read(b"OK\r\n"),
        ];

        script(open(tcp(), Some(anonymous), Default::default()), &steps)
            .expect("ANONYMOUS discloses nothing, so the session authenticates");
    }

    #[test]
    fn a_protected_transport_carries_plain_without_asking() {
        let transport = ManagesieveSessionTransport::Unix("/run/sieve.sock".to_string());
        let steps = [
            Connect(NetEndpoint::Unix("/run/sieve.sock".to_string())),
            Read(b"\"SASL\" \"PLAIN\"\r\nOK\r\n"),
            Write(AUTH_PLAIN),
            Read(b"OK\r\n"),
            Write(b"CAPABILITY\r\n"),
            Read(b"\"OWNER\" \"alice\"\r\nOK\r\n"),
        ];
        let (_, data) = script(open(transport, Some(plain()), Default::default()), &steps).unwrap();

        assert_eq!(data.capabilities.owner().unwrap(), "alice");
    }

    /// A derivation of `u32::MAX` rounds would not return, so the test
    /// ending is the proof none ran.
    #[cfg(feature = "scram")]
    #[test]
    fn a_scram_iteration_count_above_the_ceiling_fails_without_deriving() {
        use alloc::format;

        use base64::{Engine, engine::general_purpose::STANDARD as base64};
        use io_sasl::{
            rfc5801::SaslGs2ChannelBinding,
            rfc5802::{SaslScramCreds, SaslScramError},
        };

        let creds = SaslScramCreds {
            username: "user".to_string(),
            password: SecretString::from("pencil"),
            nonce: b"rOprNGfwEbeRWgbNEkqO".to_vec(),
            channel_binding: SaslGs2ChannelBinding::Unsupported,
        };

        let opts = ManagesieveSessionOpenOptions {
            scram: SaslScramOptions {
                max_iterations: Some(10_000),
                ..Default::default()
            },
            ..Default::default()
        };

        let server_first = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,\
                            s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4294967295";
        let challenge = format!("\"{}\"\r\n", base64.encode(server_first));
        let client_first = format!(
            "AUTHENTICATE \"SCRAM-SHA-256\" \"{}\"\r\n",
            base64.encode("n,,n=user,r=rOprNGfwEbeRWgbNEkqO")
        );

        let steps = [
            Connect(tcp_endpoint()),
            Read(b"\"SASL\" \"SCRAM-SHA-256\"\r\nOK\r\n"),
            Write(client_first.as_bytes()),
            Read(challenge.as_bytes()),
            Write(b"\"*\"\r\n"),
            Read(b"NO \"aborted\"\r\n"),
        ];
        let err = script(open(tcp(), Some(Sasl::ScramSha256(creds)), opts), &steps).unwrap_err();

        let ManagesieveSessionOpenError::Authenticate(ManagesieveAuthenticateError::Scram(
            SaslScramError::IterationCountTooHigh { count, max },
        )) = err
        else {
            panic!("expected IterationCountTooHigh, got {err:?}");
        };

        assert_eq!(count, u32::MAX);
        assert_eq!(max, 10_000);
    }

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

    fn tcp() -> ManagesieveSessionTransport {
        ManagesieveSessionTransport::Tcp {
            host: "localhost".to_string(),
            port: 4190,
        }
    }

    fn tcp_endpoint() -> NetEndpoint {
        NetEndpoint::Tcp {
            host: "localhost".to_string(),
            port: 4190,
        }
    }

    fn starttls() -> ManagesieveSessionOpenOptions {
        ManagesieveSessionOpenOptions {
            starttls: true,
            ..Default::default()
        }
    }

    fn plain() -> Sasl {
        SaslPlainCreds {
            authzid: None,
            authcid: "alice".to_string(),
            passwd: SecretString::from("secret"),
        }
        .into()
    }

    async fn open(
        transport: ManagesieveSessionTransport,
        sasl: Option<Sasl>,
        opts: ManagesieveSessionOpenOptions,
    ) -> Result<(Handle, ManagesieveSessionOpenData), ManagesieveSessionOpenError> {
        managesieve_session_open(IO, &transport, sasl, opts).await
    }
}
