//! # AUTHENTICATE
//!
//! The AUTHENTICATE command, the one exchange in the protocol with a
//! shape of its own ([RFC 5804 section 2.1]).
//!
//! One coroutine covers every mechanism, unlike io-imap and io-smtp
//! which carry a file per mechanism. Those two frame each mechanism
//! differently, IMAP through the `AuthMechanism` grammar of imap-types
//! and SMTP through the AUTH command plus a per-mechanism capability
//! refresh. ManageSieve frames them all identically: a mechanism name
//! and a base64 string out, a base64 string back, until the server
//! answers OK. So the mechanism is a value here rather than a module,
//! and adding one to io-sasl adds one arm.
//!
//! That also makes the server-first mechanisms free. A mechanism
//! answering the first resume with `WantsRead` has nothing to inline,
//! so the command goes out bare and the server's first challenge is fed
//! back; CRAM-MD5 is the one that needs it, and no protocol crate had
//! it before this one.
//!
//! Two mechanisms are refused rather than framed. GSSAPI and GS2-KRB5
//! are relays: what they answer is not the server's challenge but what
//! the caller's own security context made of it, so framing them takes
//! a yield vocabulary this coroutine does not have. They are named in
//! the error rather than silently skipped.
//!
//! The exchange is cancelled properly when a mechanism refuses what the
//! server said. RFC 5804 section 2.1 gives clients the `"*"` string for
//! it, and sending it leaves a session the caller can keep using
//! instead of a stream out of step with its server; a cancellation not
//! written, or whose reply was not read whole, fails with
//! [`ManagesieveAuthenticateError::CancelFailed`].
//!
//! Nothing cancels an exchange the server accepted. A mechanism refusing
//! the OK ending it, a server signature that does not verify for one,
//! fails with [`ManagesieveAuthenticateError::Unverified`], and the
//! stream is not to be used.
//!
//! [RFC 5804 section 2.1]: https://www.rfc-editor.org/rfc/rfc5804#section-2.1
//!
//! # Example
//!
//! The stream must be connected and TLS negotiated; the example reads the
//! greeting before authenticating, as a server sends it first. Both
//! coroutines are pumped by the same loop over the same read buffer.
//!
//! ```rust,no_run
//! use std::{
//!     future::Future,
//!     io::{Read, Write},
//!     net::TcpStream,
//!     pin::pin,
//! };
//!
//! use io_free::{
//!     buffer::{Handle, ReadBuffer},
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_managesieve::{
//!     coroutine::{Managesieve, ManagesieveOutput, ManagesieveYield},
//!     rfc5804::{
//!         authenticate::{
//!             ManagesieveAuthenticateOptions, managesieve_authenticate,
//!         },
//!         greeting::managesieve_greeting_get,
//!     },
//!     send::MAX_RESPONSE,
//! };
//! use io_net::{NetAnswer, NetOutput, NetReadParams, NetWriteParams, NetYield};
//! use io_sasl::rfc4616::plain::SaslPlainCreds;
//!
//! let mut stream = TcpStream::connect("localhost:4190").unwrap();
//! let mut buffer = ReadBuffer::new(4096, 2 * MAX_RESPONSE);
//! let io = Io::<Managesieve>::new();
//!
//! let greeting = managesieve_greeting_get(io, Handle(0));
//! pump(&mut stream, &mut buffer, greeting).unwrap();
//!
//! let creds = SaslPlainCreds {
//!     authzid: None,
//!     authcid: String::from("alice"),
//!     passwd: String::from("secret").into(),
//! };
//!
//! let opts = ManagesieveAuthenticateOptions {
//!     initial_response: true,
//!     ..Default::default()
//! };
//!
//! let auth = managesieve_authenticate(io, Handle(0), creds, opts);
//! let capabilities = pump(&mut stream, &mut buffer, auth).unwrap();
//!
//! println!("{capabilities}");
//!
//! fn pump<F: Future>(
//!     stream: &mut TcpStream,
//!     buffer: &mut ReadBuffer,
//!     coroutine: F,
//! ) -> F::Output {
//!     let coroutine = pin!(coroutine);
//!     let mut pump = Pump::<Managesieve, _, _>::new(coroutine, buffer);
//!
//!     loop {
//!         match pump.resume() {
//!             PumpState::Yielded {
//!                 request,
//!                 mut answer,
//!             } => match request {
//!                 ManagesieveYield::Net(NetYield::Write(NetWriteParams { bytes, .. })) => {
//!                     stream.write_all(&bytes).unwrap();
//!                     let written = NetOutput::Write(Ok(()));
//!                     answer.reply(ManagesieveOutput::Net(written));
//!                 }
//!                 ManagesieveYield::Net(NetYield::Read(NetReadParams { handle, .. })) => {
//!                     let spare = answer.spare(handle).unwrap();
//!                     let n = stream.read(spare).unwrap();
//!                     answer.filled(handle, n);
//!                 }
//!                 _ => unreachable!("a command only reads and writes"),
//!             },
//!             PumpState::Complete(output) => return output,
//!         }
//!     }
//! }
//! ```

use core::{error::Error, fmt};

use alloc::{boxed::Box, vec::Vec};

use base64::{Engine, engine::general_purpose::STANDARD as base64};
use io_free::{buffer::Handle, io::Io};
use io_net::NetAsk;
use io_random::{RandomAsk, RandomError};
#[cfg(feature = "cram-md5")]
use io_sasl::rfc2195::cram_md5::{SaslCramMd5, SaslCramMd5Error};
use io_sasl::{
    coroutine::{SaslArg, SaslCoroutine, SaslCoroutineState, SaslYield},
    login::{SaslLogin, SaslLoginError},
    mechanism::{Sasl, SaslMechanism},
    rfc4422::external::{SaslExternal, SaslExternalError},
    rfc4505::anonymous::{SaslAnonymous, SaslAnonymousError},
    rfc4616::plain::{SaslPlain, SaslPlainError},
    rfc7628::oauthbearer::{SaslOauthbearer, SaslOauthbearerError},
    xoauth2::{SaslXoauth2, SaslXoauth2Error},
};
#[cfg(feature = "scram")]
use io_sasl::{
    rfc5802::{SaslScramError, SaslScramOptions, scram_sha_1::SaslScramSha1},
    rfc7677::scram_sha_256::SaslScramSha256,
    scram_sha_512::SaslScramSha512,
};
use log::debug;
use secrecy::{ExposeSecret, SecretBox};

use crate::{
    coroutine::{ManagesieveAuthenticateIo, ManagesieveIo},
    rfc5804::{
        capability::{ManagesieveCapabilities, managesieve_capability_get},
        response::{
            ManagesieveCompletion, ManagesieveLine, ManagesieveResponseCode,
            ManagesieveResponseParseError, ManagesieveStatus,
        },
    },
    send::{
        MAX_RESPONSE, ManagesieveCommandError, ManagesieveCommandSendError, managesieve_drain,
        managesieve_line_read,
    },
    utils::string,
};

/// The random bytes a SCRAM client nonce left empty is drawn from: 144
/// bits, 24 characters once in base64.
const NONCE_LEN: usize = 18;

/// Failure causes during the ManageSieve AUTHENTICATE exchange.
#[derive(Debug)]
pub enum ManagesieveAuthenticateError {
    /// The server refused the exchange, AUTH-TOO-WEAK, ENCRYPT-NEEDED
    /// and TRANSITION-NEEDED being the codes to expect.
    Rejected(ManagesieveCompletion),
    /// Credentials were given for a mechanism this crate does not
    /// frame.
    ///
    /// io-sasl computes more mechanisms than this crate wires up: the
    /// two Kerberos relays answer with what the caller's security
    /// context produced rather than with what the server sent, which
    /// takes a yield vocabulary this coroutine does not have. They are
    /// named rather than silently skipped.
    UnsupportedMechanism(SaslMechanism),
    /// The server answered OK before the mechanism sent anything, or,
    /// for a mechanism speaking second, before the challenge it answers.
    UnexpectedOk,
    /// A challenge line was not one string.
    ///
    /// The exchange ends without answering it, the server waiting for a
    /// client response: the stream is out of step.
    InvalidChallenge,
    /// The exchange was cancelled after `failure`, and the cancellation
    /// was not written, or its reply not read whole: the stream is out of
    /// step.
    CancelFailed {
        /// Why the mechanism refused what the server said.
        failure: Box<ManagesieveAuthenticateError>,
        /// Why the cancellation failed.
        cause: ManagesieveCommandSendError,
    },
    /// The server answered OK, and the client refused its final answer
    /// with the error held: SASL data not valid base64 or refused by the
    /// mechanism, or an exchange ended before the mechanism verified it.
    ///
    /// The server holds a session the client did not verify, which no
    /// cancellation undoes: the stream is not to be used.
    Unverified(Box<ManagesieveAuthenticateError>),
    /// A challenge or a final SASL response was not valid base64.
    InvalidBase64,
    /// The SASL ANONYMOUS mechanism failed.
    Anonymous(SaslAnonymousError),
    /// The SASL CRAM-MD5 mechanism failed.
    #[cfg(feature = "cram-md5")]
    CramMd5(SaslCramMd5Error),
    /// The SASL EXTERNAL mechanism failed.
    External(SaslExternalError),
    /// The SASL LOGIN mechanism failed.
    Login(SaslLoginError),
    /// The SASL PLAIN mechanism failed.
    Plain(SaslPlainError),
    /// The SASL OAUTHBEARER mechanism failed.
    Oauthbearer(SaslOauthbearerError),
    /// The SASL XOAUTH2 mechanism failed.
    Xoauth2(SaslXoauth2Error),
    /// A SASL SCRAM profile failed.
    #[cfg(feature = "scram")]
    Scram(SaslScramError),
    /// The follow-up CAPABILITY command failed.
    Capability(ManagesieveCommandError),
    /// The response could not be parsed.
    ParseResponse(ManagesieveResponseParseError),
    /// The underlying exchange failed.
    Send(ManagesieveCommandSendError),
    /// The SCRAM client nonce left empty could not be drawn: the host's
    /// random bytes failed, before anything was written.
    Random(RandomError),
}

impl fmt::Display for ManagesieveAuthenticateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(completion) => {
                write!(f, "ManageSieve AUTHENTICATE failed: {completion}")
            }
            Self::UnsupportedMechanism(mechanism) => write!(
                f,
                "ManageSieve AUTHENTICATE failed: {} mechanism is not supported by this crate",
                mechanism.as_str()
            ),
            Self::UnexpectedOk => f.write_str(
                "ManageSieve AUTHENTICATE failed: server returned OK before the mechanism could send",
            ),
            Self::InvalidChallenge => {
                f.write_str("ManageSieve AUTHENTICATE failed: malformed server challenge")
            }
            Self::CancelFailed { failure, .. } => {
                write!(f, "{failure}, and the cancellation failed")
            }
            Self::Unverified(failure) => {
                write!(f, "{failure}, after the server accepted the exchange")
            }
            Self::InvalidBase64 => {
                f.write_str("ManageSieve AUTHENTICATE failed: invalid base64 in server challenge")
            }
            Self::Capability(err) => fmt::Display::fmt(err, f),
            Self::Random(_) => {
                f.write_str("ManageSieve AUTHENTICATE failed: client nonce not drawn")
            }
            Self::Anonymous(_)
            | Self::External(_)
            | Self::Login(_)
            | Self::Plain(_)
            | Self::Oauthbearer(_)
            | Self::Xoauth2(_)
            | Self::ParseResponse(_)
            | Self::Send(_) => f.write_str("ManageSieve AUTHENTICATE failed"),
            #[cfg(feature = "cram-md5")]
            Self::CramMd5(_) => f.write_str("ManageSieve AUTHENTICATE failed"),
            #[cfg(feature = "scram")]
            Self::Scram(_) => f.write_str("ManageSieve AUTHENTICATE failed"),
        }
    }
}

impl Error for ManagesieveAuthenticateError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::CancelFailed { cause: err, .. } => Some(err),
            Self::Unverified(failure) => failure.source(),
            Self::Anonymous(err) => Some(err),
            #[cfg(feature = "cram-md5")]
            Self::CramMd5(err) => Some(err),
            Self::External(err) => Some(err),
            Self::Login(err) => Some(err),
            Self::Plain(err) => Some(err),
            Self::Oauthbearer(err) => Some(err),
            Self::Xoauth2(err) => Some(err),
            #[cfg(feature = "scram")]
            Self::Scram(err) => Some(err),
            Self::Capability(err) => err.source(),
            Self::ParseResponse(err) => Some(err),
            Self::Send(err) => Some(err),
            Self::Random(err) => Some(err),
            _ => None,
        }
    }
}

impl From<RandomError> for ManagesieveAuthenticateError {
    fn from(err: RandomError) -> Self {
        Self::Random(err)
    }
}

impl From<SaslAnonymousError> for ManagesieveAuthenticateError {
    fn from(err: SaslAnonymousError) -> Self {
        Self::Anonymous(err)
    }
}

#[cfg(feature = "cram-md5")]
impl From<SaslCramMd5Error> for ManagesieveAuthenticateError {
    fn from(err: SaslCramMd5Error) -> Self {
        Self::CramMd5(err)
    }
}

impl From<SaslExternalError> for ManagesieveAuthenticateError {
    fn from(err: SaslExternalError) -> Self {
        Self::External(err)
    }
}

impl From<SaslLoginError> for ManagesieveAuthenticateError {
    fn from(err: SaslLoginError) -> Self {
        Self::Login(err)
    }
}

impl From<SaslPlainError> for ManagesieveAuthenticateError {
    fn from(err: SaslPlainError) -> Self {
        Self::Plain(err)
    }
}

impl From<SaslOauthbearerError> for ManagesieveAuthenticateError {
    fn from(err: SaslOauthbearerError) -> Self {
        Self::Oauthbearer(err)
    }
}

impl From<SaslXoauth2Error> for ManagesieveAuthenticateError {
    fn from(err: SaslXoauth2Error) -> Self {
        Self::Xoauth2(err)
    }
}

#[cfg(feature = "scram")]
impl From<SaslScramError> for ManagesieveAuthenticateError {
    fn from(err: SaslScramError) -> Self {
        Self::Scram(err)
    }
}

impl From<ManagesieveCommandError> for ManagesieveAuthenticateError {
    fn from(err: ManagesieveCommandError) -> Self {
        Self::Capability(err)
    }
}

impl From<ManagesieveResponseParseError> for ManagesieveAuthenticateError {
    fn from(err: ManagesieveResponseParseError) -> Self {
        Self::ParseResponse(err)
    }
}

impl From<ManagesieveCommandSendError> for ManagesieveAuthenticateError {
    fn from(err: ManagesieveCommandSendError) -> Self {
        Self::Send(err)
    }
}

/// The AUTHENTICATE command ([RFC 5804 section 2.1]).
///
/// [RFC 5804 section 2.1]: https://www.rfc-editor.org/rfc/rfc5804#section-2.1
#[derive(Clone, Debug)]
pub struct ManagesieveAuthenticateCommand {
    /// The mechanism to run, named as IANA registered it.
    pub mechanism: SaslMechanism,
    /// The mechanism's initial response, raw rather than base64.
    ///
    /// Inlining it saves the round trip of the empty challenge, and is
    /// only valid for a mechanism that speaks first.
    pub initial_response: Option<SecretBox<[u8]>>,
}

impl From<ManagesieveAuthenticateCommand> for Vec<u8> {
    fn from(cmd: ManagesieveAuthenticateCommand) -> Vec<u8> {
        let mut bytes = b"AUTHENTICATE ".to_vec();

        bytes.extend(string(cmd.mechanism.as_str().as_bytes()));

        if let Some(response) = cmd.initial_response {
            let response = base64.encode(response.expose_secret());

            bytes.push(b' ');
            bytes.extend(string(response.as_bytes()));
        }

        bytes.extend_from_slice(b"\r\n");
        bytes
    }
}

/// Options for [`managesieve_authenticate`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ManagesieveAuthenticateOptions {
    /// Inline the mechanism's initial response with the command,
    /// saving the round trip of the empty challenge.
    ///
    /// Unlike IMAP, which needs the RFC 4959 capability for this, the
    /// ManageSieve grammar carries an initial response unconditionally,
    /// so a caller can turn it on against any server. A mechanism that
    /// speaks second ignores it.
    pub initial_response: bool,
    /// Read the capabilities again once authentication succeeds.
    ///
    /// A server may change them: OWNER only appears authenticated, and
    /// LANGUAGE and MAXREDIRECTS may be per-user. Off by default, since
    /// it costs a round trip a caller may not need.
    pub ensure_capabilities: bool,
    /// The bounds on the iteration count a SCRAM server may announce.
    #[cfg(feature = "scram")]
    pub scram: SaslScramOptions,
}

impl ManagesieveAuthenticateOptions {
    /// Builds the mechanism `sasl` describes.
    ///
    /// The Kerberos relays are refused as unsupported, and so is
    /// whatever io-sasl gains under a feature this crate does not enable
    /// but another crate in the build does.
    fn mechanism(&self, sasl: Sasl) -> Result<Mechanism, ManagesieveAuthenticateError> {
        let mechanism = match sasl {
            Sasl::Anonymous(creds) => Mechanism::Anonymous(SaslAnonymous::new(creds)),
            #[cfg(feature = "cram-md5")]
            Sasl::CramMd5(creds) => Mechanism::CramMd5(SaslCramMd5::new(creds)),
            Sasl::External(creds) => Mechanism::External(SaslExternal::new(creds)),
            Sasl::Login(creds) => Mechanism::Login(SaslLogin::new(creds)),
            Sasl::Plain(creds) => Mechanism::Plain(SaslPlain::new(creds)),
            Sasl::Oauthbearer(creds) => Mechanism::Oauthbearer(SaslOauthbearer::new(creds)),
            Sasl::Xoauth2(creds) => Mechanism::Xoauth2(SaslXoauth2::new(creds)),
            #[cfg(feature = "scram")]
            Sasl::ScramSha1(creds) => {
                Mechanism::ScramSha1(SaslScramSha1::new(creds, self.scram.clone()))
            }
            #[cfg(feature = "scram")]
            Sasl::ScramSha256(creds) => {
                Mechanism::ScramSha256(SaslScramSha256::new(creds, self.scram.clone()))
            }
            #[cfg(feature = "scram")]
            Sasl::ScramSha512(creds) => {
                Mechanism::ScramSha512(SaslScramSha512::new(creds, self.scram.clone()))
            }
            sasl => {
                let mechanism = sasl.mechanism();
                return Err(ManagesieveAuthenticateError::UnsupportedMechanism(
                    mechanism,
                ));
            }
        };

        Ok(mechanism)
    }
}

/// Runs the AUTHENTICATE exchange of the mechanism `sasl` describes.
///
/// Anything converting into a [`Sasl`] is accepted, so a caller passes
/// the per-mechanism credential struct directly. SCRAM credentials carry
/// their client nonce, which RFC 5802 wants unpredictable: one left empty
/// is drawn before anything is written, 18 random bytes asked of the host
/// in base64, a failure being [`ManagesieveAuthenticateError::Random`].
/// One given is sent untouched.
///
/// The exchange reads a logical line at a time, answering each challenge
/// before the response is over. The lines read before the command or a
/// client response is written cannot answer it and are skipped, but for a
/// BYE, which ends the exchange without writing. A mechanism refusing a
/// challenge cancels the exchange with the `"*"` string, reads the reply
/// and fails with the mechanism's error. An OK ending the exchange before
/// the mechanism sent its credentials, or before a mechanism speaking
/// second got its challenge, fails with
/// [`ManagesieveAuthenticateError::UnexpectedOk`]. A failure on the OK
/// itself (SASL data that is not base64 or that the mechanism refuses, an
/// end the mechanism refuses) has nothing left to cancel and fails with
/// [`ManagesieveAuthenticateError::Unverified`]. Returns the capabilities
/// read back when `opts.ensure_capabilities` asked for them, an empty set
/// otherwise.
pub async fn managesieve_authenticate<V: ManagesieveAuthenticateIo>(
    io: Io<V>,
    handle: Handle,
    sasl: impl Into<Sasl>,
    opts: ManagesieveAuthenticateOptions,
) -> Result<ManagesieveCapabilities, ManagesieveAuthenticateError> {
    let mut sasl = sasl.into();

    if let Some(nonce) = scram_nonce_empty(&mut sasl) {
        debug!("draw scram client nonce");
        let random = io.random_bytes(NONCE_LEN).await?;
        *nonce = base64.encode(random).into_bytes();
    }

    debug!("start mechanism");
    let mut mechanism = Box::new(opts.mechanism(sasl)?);
    let name = mechanism.mechanism();
    let payload = mechanism.resume(SaslArg::None)?.map(SecretBox::from);

    let inline = opts.initial_response && inlines(name);
    let speaks_second = payload.is_none();
    let mut challenged = false;

    let (initial_response, mut pending) = match payload {
        Some(payload) if inline => (Some(payload), None),
        payload => (None, payload),
    };

    let cmd = ManagesieveAuthenticateCommand {
        mechanism: name,
        initial_response,
    };

    if managesieve_drain(io, handle).await {
        debug!("session closed before the command, not sending it");
    } else {
        debug!("send auth");
        write(io, handle, cmd.into()).await?;
    }

    let completion = loop {
        debug!("read challenge");
        let mut taken = 0;

        let line = match managesieve_line_read(io, handle, &mut taken, false).await? {
            ManagesieveLine::Completion(completion) => break completion,
            ManagesieveLine::Data(line) => line,
        };

        let Some(challenge) = line.string(0) else {
            return Err(ManagesieveAuthenticateError::InvalidChallenge);
        };

        let payload = match pending.take() {
            Some(payload) => Ok(Some(payload)),
            None => {
                challenged = true;

                match base64.decode(challenge) {
                    Ok(challenge) => mechanism
                        .resume(SaslArg::Input(&challenge))
                        .map(|payload| payload.map(SecretBox::from)),
                    Err(_) => Err(ManagesieveAuthenticateError::InvalidBase64),
                }
            }
        };

        let payload = match payload {
            Ok(payload) => payload,
            Err(err) => return Err(managesieve_auth_cancel(io, handle, err).await),
        };

        if managesieve_drain(io, handle).await {
            debug!("session closed before the client response, not sending it");
            continue;
        }

        let payload = payload.as_ref().map(ExposeSecret::expose_secret);

        debug!("send auth response");
        write(io, handle, client_response(payload.unwrap_or_default())).await?;
    };

    if completion.status != ManagesieveStatus::Ok {
        return Err(ManagesieveAuthenticateError::Rejected(completion));
    }

    if pending.is_some() || (speaks_second && !challenged) {
        return Err(ManagesieveAuthenticateError::UnexpectedOk);
    }

    let verified = match &completion.code {
        Some(ManagesieveResponseCode::Sasl(data)) => match base64.decode(data) {
            Ok(data) => mechanism.resume(SaslArg::Input(&data)),
            Err(_) => Err(ManagesieveAuthenticateError::InvalidBase64),
        },
        _ => Ok(None),
    };

    if let Err(err) = verified.and_then(|_| mechanism.resume(SaslArg::Done)) {
        debug!("final answer refused, session not verified");
        return Err(ManagesieveAuthenticateError::Unverified(Box::new(err)));
    }

    let capabilities = match opts.ensure_capabilities {
        true => {
            debug!("fetch capabilities");
            managesieve_capability_get(io, handle).await?
        }
        false => ManagesieveCapabilities::default(),
    };

    debug!("authenticated");
    Ok(capabilities)
}

/// Whether a mechanism's first payload may go inline with the command.
///
/// draft-murchison-sasl-login is server-first, prompting for the
/// username, even though io-sasl computes that username without a
/// challenge. Inlining it would be an initial response for a mechanism
/// sending data in the initial challenge, which RFC 5804 section 2.1
/// tells servers to reject.
fn inlines(mechanism: SaslMechanism) -> bool {
    mechanism != SaslMechanism::Login
}

/// The nonce of SCRAM credentials left empty, to draw.
fn scram_nonce_empty(sasl: &mut Sasl) -> Option<&mut Vec<u8>> {
    match sasl {
        #[cfg(feature = "scram")]
        Sasl::ScramSha1(creds) | Sasl::ScramSha256(creds) | Sasl::ScramSha512(creds)
            if creds.nonce.is_empty() =>
        {
            Some(&mut creds.nonce)
        }
        _ => None,
    }
}

/// Writes `bytes`, a failure of the host being one of the exchange.
async fn write<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
    bytes: Vec<u8>,
) -> Result<(), ManagesieveAuthenticateError> {
    io.write_owned(handle, bytes)
        .await
        .map_err(ManagesieveCommandSendError::from)?;

    Ok(())
}

/// Frames a client response: base64, then a ManageSieve string.
fn client_response(payload: &[u8]) -> Vec<u8> {
    let mut bytes = string(base64.encode(payload).as_bytes());
    bytes.extend_from_slice(b"\r\n");
    bytes
}

/// Sends the `"*"` cancelling the exchange and reads the reply, then
/// gives back `err`, the failure of the mechanism that refused, whatever
/// the reply.
///
/// The reply itself is thrown away: what the caller needs is why the
/// mechanism refused, and reading it is only what leaves the session
/// usable. The lines read before the `"*"` is written answer nothing and
/// are skipped, but for a BYE, which is read as the reply without
/// writing. A cancellation not written, or a reply not read whole (the
/// connection dying, a line that does not parse, a reply past
/// [`MAX_RESPONSE`] bytes), gives back
/// [`ManagesieveAuthenticateError::CancelFailed`] around `err`: the
/// stream is out of step.
async fn managesieve_auth_cancel<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
    err: ManagesieveAuthenticateError,
) -> ManagesieveAuthenticateError {
    let failed = |err, cause| {
        debug!("cancellation failed: {cause}");

        ManagesieveAuthenticateError::CancelFailed {
            failure: Box::new(err),
            cause,
        }
    };

    debug!("cancel exchange");

    if managesieve_drain(io, handle).await {
        debug!("session closed before the cancellation, not sending it");
    } else if let Err(cause) = io.write_owned(handle, b"\"*\"\r\n".to_vec()).await {
        return failed(err, cause.into());
    }

    debug!("read cancellation reply");
    let mut taken = 0;

    loop {
        match managesieve_line_read(io, handle, &mut taken, false).await {
            Ok(ManagesieveLine::Completion(_)) => return err,
            Ok(ManagesieveLine::Data(_)) if taken >= MAX_RESPONSE => {
                return failed(err, ManagesieveCommandSendError::ResponseTooLarge);
            }
            Ok(ManagesieveLine::Data(_)) => continue,
            Err(cause) => return failed(err, cause),
        }
    }
}

/// The mechanisms this crate frames, one arm per [`Sasl`] variant it
/// accepts.
enum Mechanism {
    Anonymous(SaslAnonymous),
    #[cfg(feature = "cram-md5")]
    CramMd5(SaslCramMd5),
    External(SaslExternal),
    Login(SaslLogin),
    Plain(SaslPlain),
    Oauthbearer(SaslOauthbearer),
    Xoauth2(SaslXoauth2),
    #[cfg(feature = "scram")]
    ScramSha1(SaslScramSha1),
    #[cfg(feature = "scram")]
    ScramSha256(SaslScramSha256),
    #[cfg(feature = "scram")]
    ScramSha512(SaslScramSha512),
}

impl Mechanism {
    /// The tag naming this mechanism on the wire.
    fn mechanism(&self) -> SaslMechanism {
        match self {
            Self::Anonymous(mechanism) => mechanism.mechanism(),
            #[cfg(feature = "cram-md5")]
            Self::CramMd5(mechanism) => mechanism.mechanism(),
            Self::External(mechanism) => mechanism.mechanism(),
            Self::Login(mechanism) => mechanism.mechanism(),
            Self::Plain(mechanism) => mechanism.mechanism(),
            Self::Oauthbearer(mechanism) => mechanism.mechanism(),
            Self::Xoauth2(mechanism) => mechanism.mechanism(),
            #[cfg(feature = "scram")]
            Self::ScramSha1(mechanism) => mechanism.mechanism(),
            #[cfg(feature = "scram")]
            Self::ScramSha256(mechanism) => mechanism.mechanism(),
            #[cfg(feature = "scram")]
            Self::ScramSha512(mechanism) => mechanism.mechanism(),
        }
    }

    /// Advances the mechanism, normalising its yield and its failure.
    fn resume(
        &mut self,
        arg: SaslArg<'_>,
    ) -> Result<Option<Vec<u8>>, ManagesieveAuthenticateError> {
        match self {
            Self::Anonymous(mechanism) => step(mechanism.resume(arg)).map_err(Into::into),
            #[cfg(feature = "cram-md5")]
            Self::CramMd5(mechanism) => step(mechanism.resume(arg)).map_err(Into::into),
            Self::External(mechanism) => step(mechanism.resume(arg)).map_err(Into::into),
            Self::Login(mechanism) => step(mechanism.resume(arg)).map_err(Into::into),
            Self::Plain(mechanism) => step(mechanism.resume(arg)).map_err(Into::into),
            Self::Oauthbearer(mechanism) => step(mechanism.resume(arg)).map_err(Into::into),
            Self::Xoauth2(mechanism) => step(mechanism.resume(arg)).map_err(Into::into),
            #[cfg(feature = "scram")]
            Self::ScramSha1(mechanism) => step(mechanism.resume(arg)).map_err(Into::into),
            #[cfg(feature = "scram")]
            Self::ScramSha256(mechanism) => step(mechanism.resume(arg)).map_err(Into::into),
            #[cfg(feature = "scram")]
            Self::ScramSha512(mechanism) => step(mechanism.resume(arg)).map_err(Into::into),
        }
    }
}

/// Turns one mechanism step into the payload it wants written.
///
/// A mechanism waiting for the server and one that has finished
/// speaking both answer [`None`], which the framing treats the same
/// way: it writes nothing of its own.
fn step<E>(state: SaslCoroutineState<SaslYield, Result<(), E>>) -> Result<Option<Vec<u8>>, E> {
    match state {
        SaslCoroutineState::Yielded(SaslYield::WantsWrite(payload)) => Ok(Some(payload)),
        SaslCoroutineState::Yielded(SaslYield::WantsRead) => Ok(None),
        SaslCoroutineState::Complete(result) => result.map(|()| None),
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use io_sasl::mechanism::SaslMechanism;

    use crate::rfc5804::authenticate::ManagesieveAuthenticateCommand;

    #[test]
    fn the_command_keeps_its_initial_response_out_of_debug() {
        let cmd = ManagesieveAuthenticateCommand {
            mechanism: SaslMechanism::Plain,
            initial_response: Some(b"\0alice\0secret".to_vec().into()),
        };

        let debug = format!("{cmd:?}");
        let secret = format!("{:?}", b"secret");

        assert!(!debug.contains(secret.trim_matches(['[', ']'])), "{debug}");
    }
}
