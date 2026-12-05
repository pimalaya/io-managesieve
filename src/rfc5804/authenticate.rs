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
//! instead of a stream out of step with its server.
//!
//! [RFC 5804 section 2.1]: https://www.rfc-editor.org/rfc/rfc5804#section-2.1
//! # Example
//!
//! ```rust,no_run
//! use std::{
//!     io::{Read, Write},
//!     net::TcpStream,
//!     pin::pin,
//! };
//!
//! use io_free::{
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::Handle,
//!     pump::{Pump, PumpState},
//! };
//! use io_managesieve::{
//!     coroutine::{Managesieve, ManagesieveOutput, ManagesieveYield},
//!     rfc5804::authenticate::{
//!         ManagesieveAuthenticateOptions, managesieve_authenticate,
//!     },
//! };
//! use io_sasl::rfc4616::plain::SaslPlainCreds;
//!
//! let mut stream = TcpStream::connect("localhost:4190").unwrap();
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
//! let io = Io::<Managesieve>::new();
//! let auth = managesieve_authenticate(io, Handle(0), creds, opts);
//! let coroutine = pin!(auth);
//! let buffer = ReadBuffer::new(4096, 1024 * 1024);
//! let mut pump = Pump::<Managesieve, _, _>::new(coroutine, buffer);
//!
//! let capabilities = loop {
//!     match pump.resume() {
//!         PumpState::Yielded {
//!             request,
//!             mut answer,
//!         } => match request {
//!             ManagesieveYield::Write((_, bytes)) => {
//!                 stream.write_all(&bytes).unwrap();
//!                 answer.reply(ManagesieveOutput::Write(Ok(())));
//!             }
//!             ManagesieveYield::Read((handle, _)) => {
//!                 let spare = answer.spare(handle).unwrap();
//!                 let n = stream.read(spare).unwrap();
//!                 answer.filled(handle, n);
//!             }
//!             _ => unreachable!("a command only reads and writes"),
//!         },
//!         PumpState::Complete(output) => break output.unwrap(),
//!     }
//! };
//!
//! println!("{capabilities}");
//! ```

use alloc::{boxed::Box, vec::Vec};

use base64::{Engine, engine::general_purpose::STANDARD as base64};
use io_free::{io::Io, net::Handle};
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
use thiserror::Error;

use crate::{
    coroutine::ManagesieveIo,
    rfc5804::{
        capability::{
            ManagesieveCapabilities, ManagesieveCapabilityGetError, managesieve_capability_get,
        },
        response::{
            ManagesieveCompletion, ManagesieveLine, ManagesieveResponseCode,
            ManagesieveResponseParseError, ManagesieveStatus,
        },
    },
    send::{MAX_RESPONSE, ManagesieveCommandSendError, managesieve_drain, managesieve_line_read},
    utils::string,
};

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

/// Failure causes during the ManageSieve AUTHENTICATE exchange.
#[derive(Debug, Error)]
pub enum ManagesieveAuthenticateError {
    /// The server refused the exchange, AUTH-TOO-WEAK, ENCRYPT-NEEDED
    /// and TRANSITION-NEEDED being the codes to expect.
    #[error("ManageSieve AUTHENTICATE failed: {0}")]
    Rejected(ManagesieveCompletion),
    /// Credentials were given for a mechanism this crate does not
    /// frame.
    ///
    /// io-sasl computes more mechanisms than this crate wires up: the
    /// two Kerberos relays answer with what the caller's security
    /// context produced rather than with what the server sent, which
    /// takes a yield vocabulary this coroutine does not have. They are
    /// named rather than silently skipped.
    #[error("ManageSieve AUTHENTICATE failed: {} mechanism is not supported by this crate", .0.as_str())]
    UnsupportedMechanism(SaslMechanism),
    /// The server answered OK before the mechanism sent anything.
    #[error("ManageSieve AUTHENTICATE failed: server returned OK before the mechanism could send")]
    UnexpectedOk,
    /// A challenge line was not one string.
    #[error("ManageSieve AUTHENTICATE failed: malformed server challenge")]
    InvalidChallenge,
    /// A challenge or a final SASL response was not valid base64.
    #[error("ManageSieve AUTHENTICATE failed: invalid base64 in server challenge")]
    InvalidBase64,
    /// The SASL ANONYMOUS mechanism failed.
    #[error("ManageSieve AUTHENTICATE failed: {0}")]
    Anonymous(#[from] SaslAnonymousError),
    /// The SASL CRAM-MD5 mechanism failed.
    #[cfg(feature = "cram-md5")]
    #[error("ManageSieve AUTHENTICATE failed: {0}")]
    CramMd5(#[from] SaslCramMd5Error),
    /// The SASL EXTERNAL mechanism failed.
    #[error("ManageSieve AUTHENTICATE failed: {0}")]
    External(#[from] SaslExternalError),
    /// The SASL LOGIN mechanism failed.
    #[error("ManageSieve AUTHENTICATE failed: {0}")]
    Login(#[from] SaslLoginError),
    /// The SASL PLAIN mechanism failed.
    #[error("ManageSieve AUTHENTICATE failed: {0}")]
    Plain(#[from] SaslPlainError),
    /// The SASL OAUTHBEARER mechanism failed.
    #[error("ManageSieve AUTHENTICATE failed: {0}")]
    Oauthbearer(#[from] SaslOauthbearerError),
    /// The SASL XOAUTH2 mechanism failed.
    #[error("ManageSieve AUTHENTICATE failed: {0}")]
    Xoauth2(#[from] SaslXoauth2Error),
    /// A SASL SCRAM profile failed.
    #[cfg(feature = "scram")]
    #[error("ManageSieve AUTHENTICATE failed: {0}")]
    Scram(#[from] SaslScramError),
    /// The follow-up CAPABILITY command failed.
    #[error(transparent)]
    Capability(#[from] ManagesieveCapabilityGetError),
    /// The response could not be parsed.
    #[error("ManageSieve AUTHENTICATE failed: {0}")]
    ParseResponse(#[from] ManagesieveResponseParseError),
    /// The underlying exchange failed.
    #[error("ManageSieve AUTHENTICATE failed: {0}")]
    Send(#[from] ManagesieveCommandSendError),
}

/// Runs the AUTHENTICATE exchange of the mechanism `sasl` describes.
///
/// Anything converting into a [`Sasl`] is accepted, so a caller passes
/// the per-mechanism credential struct directly. A SCRAM exchange draws
/// nothing here: its client nonce travels with the credentials, so this
/// coroutine stays free of randomness.
///
/// The exchange reads a logical line at a time, answering each challenge
/// before the response is over. A mechanism refusing a challenge cancels
/// the exchange with the `"*"` string, reads the reply and fails with the
/// mechanism's error. Returns the capabilities read back when
/// `opts.ensure_capabilities` asked for them, an empty set otherwise.
pub async fn managesieve_authenticate<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
    sasl: impl Into<Sasl>,
    opts: ManagesieveAuthenticateOptions,
) -> Result<ManagesieveCapabilities, ManagesieveAuthenticateError> {
    debug!("start mechanism");
    let mut mechanism = Box::new(opts.mechanism(sasl.into())?);
    let name = mechanism.mechanism();
    let payload = mechanism.resume(SaslArg::None)?.map(SecretBox::from);

    let inline = opts.initial_response && inlines(name);

    let (initial_response, mut pending) = match payload {
        Some(payload) if inline => (Some(payload), None),
        payload => (None, payload),
    };

    let cmd = ManagesieveAuthenticateCommand {
        mechanism: name,
        initial_response,
    };

    managesieve_drain(io, handle).await;

    debug!("send auth");
    write(io, handle, cmd.into()).await?;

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
            None => match base64.decode(challenge) {
                Ok(challenge) => mechanism
                    .resume(SaslArg::Input(&challenge))
                    .map(|payload| payload.map(SecretBox::from)),
                Err(_) => Err(ManagesieveAuthenticateError::InvalidBase64),
            },
        };

        let payload = match payload {
            Ok(payload) => payload,
            Err(err) => return Err(managesieve_auth_cancel(io, handle, err).await),
        };

        let payload = payload.as_ref().map(ExposeSecret::expose_secret);

        debug!("send auth response");
        write(io, handle, client_response(payload.unwrap_or_default())).await?;
    };

    if completion.status != ManagesieveStatus::Ok {
        return Err(ManagesieveAuthenticateError::Rejected(completion));
    }

    if pending.is_some() {
        return Err(ManagesieveAuthenticateError::UnexpectedOk);
    }

    if let Some(ManagesieveResponseCode::Sasl(data)) = &completion.code {
        let data = base64
            .decode(data)
            .map_err(|_| ManagesieveAuthenticateError::InvalidBase64)?;

        mechanism.resume(SaslArg::Input(&data))?;
    }

    mechanism.resume(SaslArg::Done)?;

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
/// usable. A connection dying under the cancellation, or a reply past
/// [`MAX_RESPONSE`] bytes, is not worth reporting over the failure that
/// caused it.
async fn managesieve_auth_cancel<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
    err: ManagesieveAuthenticateError,
) -> ManagesieveAuthenticateError {
    debug!("cancel exchange");

    if let Err(cause) = io.write_owned(handle, b"\"*\"\r\n".to_vec()).await {
        debug!("cancellation not sent: {cause}");
        return err;
    }

    debug!("read cancellation reply");
    let mut taken = 0;

    while taken < MAX_RESPONSE {
        match managesieve_line_read(io, handle, &mut taken, false).await {
            Ok(ManagesieveLine::Completion(_)) => break,
            Ok(ManagesieveLine::Data(_)) => continue,
            Err(cause) => {
                debug!("cancellation got no reply: {cause}");
                break;
            }
        }
    }

    err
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
    use core::future::Future;

    use alloc::{format, string::String};

    use io_free::io::Io;
    use io_sasl::{
        login::SaslLoginCreds, rfc4616::plain::SaslPlainCreds, rfc4752::gssapi::SaslGssapiCreds,
    };
    use secrecy::SecretString;

    use crate::{
        coroutine::{
            Managesieve,
            script::{HANDLE, Step::*, script},
        },
        rfc5804::authenticate::*,
        send::managesieve_response_read,
    };

    const IO: Io<Managesieve> = Io::new();

    const AUTH_PLAIN: &[u8] = b"AUTHENTICATE \"PLAIN\" \"AGFsaWNlAHNlY3JldA==\"\r\n";

    const PLAIN_RESPONSE: &[u8] = b"\"AGFsaWNlAHNlY3JldA==\"\r\n";

    #[test]
    fn initial_response_success_returns_ok() {
        let steps = [Write(AUTH_PLAIN), Read(b"OK\r\n")];
        script(auth(plain(), inline()), &steps).unwrap();
    }

    #[test]
    fn plain_without_initial_response_answers_the_empty_challenge() {
        let steps = [
            Write(b"AUTHENTICATE \"PLAIN\"\r\n"),
            Read(b"\"\"\r\n"),
            Write(PLAIN_RESPONSE),
            Read(b"OK\r\n"),
        ];
        script(auth(plain(), Default::default()), &steps).unwrap();
    }

    /// The empty challenge and the completion arrive in one read, which a
    /// server has no reason to do and a proxy or a test double very well
    /// might: the completion is already buffered, so the exchange ends
    /// rather than waiting for bytes nobody will send.
    #[test]
    fn a_read_carrying_more_than_one_line_is_drained_before_asking_for_another() {
        let steps = [
            Write(b"AUTHENTICATE \"PLAIN\"\r\n"),
            Read(b"\"\"\r\nOK\r\n"),
            Write(PLAIN_RESPONSE),
        ];
        script(auth(plain(), Default::default()), &steps).unwrap();
    }

    #[test]
    fn an_ok_before_the_credentials_returns_unexpected_ok_error() {
        let steps = [Write(b"AUTHENTICATE \"PLAIN\"\r\n"), Read(b"OK\r\n")];
        let err = script(auth(plain(), Default::default()), &steps).unwrap_err();

        assert!(matches!(err, ManagesieveAuthenticateError::UnexpectedOk));
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let steps = [
            Write(AUTH_PLAIN),
            Read(b"NO (ENCRYPT-NEEDED) \"Use TLS\"\r\n"),
        ];
        let err = script(auth(plain(), inline()), &steps).unwrap_err();

        let ManagesieveAuthenticateError::Rejected(completion) = err else {
            panic!("expected Rejected, got {err:?}");
        };

        assert_eq!(
            completion.code,
            Some(ManagesieveResponseCode::EncryptNeeded)
        );
    }

    /// PLAIN has nothing left to answer once its credentials went inline,
    /// so the refusal is the mechanism's; the exchange is cancelled with
    /// the `"*"` string RFC 5804 section 2.1 gives clients, which leaves
    /// the session usable.
    #[test]
    fn an_extra_challenge_cancels_the_exchange_and_reports_the_mechanism() {
        let steps = [
            Write(AUTH_PLAIN),
            Read(b"\"\"\r\n"),
            Write(b"\"*\"\r\n"),
            Read(b"NO \"Authentication aborted\"\r\n"),
        ];
        let err = script(auth(plain(), inline()), &steps).unwrap_err();

        assert!(matches!(
            err,
            ManagesieveAuthenticateError::Plain(SaslPlainError::UnexpectedChallenge)
        ));
    }

    /// A connection dying under the cancellation is not worth reporting
    /// over the failure that caused it.
    #[test]
    fn an_unanswered_cancellation_returns_the_mechanism_error() {
        let steps = [
            Write(AUTH_PLAIN),
            Read(b"\"\"\r\n"),
            Write(b"\"*\"\r\n"),
            Read(b""),
        ];
        let err = script(auth(plain(), inline()), &steps).unwrap_err();

        assert!(matches!(
            err,
            ManagesieveAuthenticateError::Plain(SaslPlainError::UnexpectedChallenge)
        ));
    }

    #[test]
    fn ensure_capabilities_reads_them_back() {
        let opts = ManagesieveAuthenticateOptions {
            initial_response: true,
            ensure_capabilities: true,
            #[cfg(feature = "scram")]
            scram: Default::default(),
        };
        let steps = [
            Write(AUTH_PLAIN),
            Read(b"OK\r\n"),
            Write(b"CAPABILITY\r\n"),
            Read(b"\"OWNER\" \"alice@example.org\"\r\nOK\r\n"),
        ];
        let capabilities = script(auth(plain(), opts), &steps).unwrap();

        assert_eq!(capabilities.owner().unwrap(), "alice@example.org");
    }

    /// LOGIN speaks second here, so the second challenge is fed to the
    /// mechanism and has to decode first.
    #[test]
    fn a_malformed_challenge_returns_invalid_base64_error() {
        let steps = [
            Write(b"AUTHENTICATE \"LOGIN\"\r\n"),
            Read(b"\"VXNlcm5hbWU6\"\r\n"),
            Write(b"\"YWxpY2U=\"\r\n"),
            Read(b"\"not base64!!\"\r\n"),
            Write(b"\"*\"\r\n"),
            Read(b"NO \"aborted\"\r\n"),
        ];
        let err = script(auth(login(), Default::default()), &steps).unwrap_err();

        assert!(matches!(err, ManagesieveAuthenticateError::InvalidBase64));
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"AUTHENTICATE \"PLAIN\"\r\n"), Read(b"")];
        let err = script(auth(plain(), Default::default()), &steps).unwrap_err();

        assert!(matches!(
            err,
            ManagesieveAuthenticateError::Send(ManagesieveCommandSendError::Eof)
        ));
    }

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

    #[test]
    fn an_unsupported_mechanism_fails_before_writing() {
        let creds = SaslGssapiCreds {
            token: b"token".to_vec(),
        };
        let err = script(auth(creds, Default::default()), &[]).unwrap_err();

        assert!(matches!(
            err,
            ManagesieveAuthenticateError::UnsupportedMechanism(SaslMechanism::Gssapi)
        ));
    }

    /// A line read before the command was written answers no challenge:
    /// the exchange reads the server's answer to its own command.
    #[test]
    fn a_line_read_before_the_command_answers_no_challenge() {
        let steps = [
            Read(b"OK\r\n\"stale\"\r\n"),
            Write(AUTH_PLAIN),
            Read(b"OK\r\n"),
        ];
        let exchange = async {
            managesieve_response_read(IO, HANDLE).await.unwrap();
            auth(plain(), inline()).await
        };

        script(exchange, &steps).unwrap();
    }

    fn auth(
        sasl: impl Into<Sasl>,
        opts: ManagesieveAuthenticateOptions,
    ) -> impl Future<Output = Result<ManagesieveCapabilities, ManagesieveAuthenticateError>> {
        managesieve_authenticate(IO, HANDLE, sasl, opts)
    }

    fn inline() -> ManagesieveAuthenticateOptions {
        ManagesieveAuthenticateOptions {
            initial_response: true,
            ..Default::default()
        }
    }

    fn plain() -> SaslPlainCreds {
        SaslPlainCreds {
            authzid: None,
            authcid: String::from("alice"),
            passwd: SecretString::from("secret"),
        }
    }

    fn login() -> SaslLoginCreds {
        SaslLoginCreds {
            username: String::from("alice"),
            password: SecretString::from("secret"),
        }
    }
}
