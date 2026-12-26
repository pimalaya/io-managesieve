//! # PIM
//!
//! ManageSieve as a backend of io-pim's contract: [`ManagesievePimConfig`]
//! opens the [`ManagesieveSession`] its caller keeps and lends to every
//! ManageSieve command, serving no capability of the contract.
//!
//! It declares no row (io-pim's `PimCapabilities`), every capability
//! answered `Unsupported`, so a router never picks it. It opens the session
//! with the secret given in clear, keeps it alive with `NOOP` and closes it
//! with `LOGOUT` (`PimSessionOpen`); a session a failure lost is never
//! reopened, its commands failing.

use core::time::Duration;

use alloc::{vec, vec::Vec};

use io_free::{buffer::Handle, io::Io};
use io_net::{NetAsk, NetError, NetTimeoutRefused};
use io_pim::{
    capability::{PimCapabilities, PimCapability, PimSupport},
    error::{PimError, PimErrorCode, Result},
    mail::{
        envelope::PimEnvelopeList,
        flag::PimFlagWrite,
        mailbox::{PimMailboxCreate, PimMailboxDelete, PimMailboxList, PimMailboxRename},
        message::{
            PimMessageAdd, PimMessageCopy, PimMessageGet, PimMessageMove, PimMessageTrash,
            PimSubmit,
        },
        search::PimEnvelopeSearch,
        vacation::{PimVacationGet, PimVacationSet},
    },
    sasl::PimSasl,
    session::{PimBackend, PimSession, PimSessionOpen},
};
use log::debug;
use secrecy::SecretString;

use crate::{
    client::{ManagesieveRunIo, ManagesieveSession},
    rfc5804::{authenticate::ManagesieveAuthenticateError, noop::managesieve_noop},
    session::{
        ManagesieveSessionOpenError, ManagesieveSessionOpenOptions, ManagesieveSessionTransport,
        managesieve_session_connect, managesieve_session_start,
    },
};

/// How long the closing of a session waits for the reply to its `LOGOUT`.
const LOGOUT_TIMEOUT: Duration = Duration::from_secs(5);

/// The ManageSieve account: where to connect, the session options
/// (STARTTLS, cleartext credentials, ALPN, the network profile) and the
/// SASL mechanism, skipped over a local socket.
pub struct ManagesievePimConfig {
    /// Where to connect.
    pub transport: ManagesieveSessionTransport,
    /// How the session opens.
    pub session: ManagesieveSessionOpenOptions,
    /// How the session authenticates.
    pub sasl: Option<PimSasl>,
}

/// A session kept between calls, the server keeping it while idle.
impl PimBackend for ManagesievePimConfig {
    type Session = ManagesieveSession;
}

impl PimSession for ManagesieveSession {
    /// Whether a command lost the connection.
    fn is_lost(&self) -> bool {
        self.lost
    }

    /// The one stream the commands run on.
    fn handles(&self) -> Vec<Handle> {
        vec![self.handle]
    }
}

impl<V: ManagesieveRunIo> PimSessionOpen<V> for ManagesievePimConfig {
    /// Connects, then starts the session with the credentials of `secret`,
    /// none over a local socket or without SASL. A start failing closes its
    /// stream, coded `secret` when the server refused the credentials.
    async fn session_open(
        &self,
        io: Io<V>,
        secret: Option<SecretString>,
    ) -> Result<ManagesieveSession> {
        let (transport, opts) = (&self.transport, &self.session);
        let sasl = match (transport, &self.sasl) {
            (ManagesieveSessionTransport::Unix(_), _) | (_, None) => None,
            (
                ManagesieveSessionTransport::Tcp { host, port }
                | ManagesieveSessionTransport::Tls { host, port },
                Some(sasl),
            ) => Some(sasl.creds(secret, host, *port)),
        };

        let session =
            |err: ManagesieveSessionOpenError| PimError::caused(PimErrorCode::Session, &err);
        let handle = managesieve_session_connect(io, transport, opts)
            .await
            .map_err(session)?;

        let started = managesieve_session_start(io, handle, transport, sasl, opts.clone()).await;
        let err = match started {
            Ok(_) => {
                let lost = false;
                return Ok(ManagesieveSession { handle, lost });
            }
            Err(err) => err,
        };

        let _ = io.close(handle).await;
        let refused = matches!(
            &err,
            ManagesieveSessionOpenError::Authenticate(ManagesieveAuthenticateError::Rejected(_))
        );

        match refused {
            true => Err(PimError::caused(PimErrorCode::Secret, &err)),
            false => Err(session(err)),
        }
    }

    /// `NOOP` on the session.
    async fn session_keep(&self, io: Io<V>, session: &mut ManagesieveSession) -> Result<()> {
        let handle = session.handle;
        let noop = session.guard(managesieve_noop(io, handle, None)).await;
        noop.map(drop)
            .map_err(|err| PimError::caused(PimErrorCode::Session, &err))
    }

    /// `LOGOUT` unless the session is lost, its reply waited for a few
    /// seconds at most, then closes its stream in any case: the `LOGOUT`
    /// failure first, else the close's.
    async fn session_close(&self, io: Io<V>, session: ManagesieveSession) -> Result<()> {
        let logout = match session.lost {
            true => Ok(()),
            false => logout(io, session.handle).await,
        };
        let closed = io.close(session.handle).await;
        let closed = closed.map_err(|err| PimError::caused(PimErrorCode::Session, &err));

        logout.and(closed)
    }
}

/// Writes `LOGOUT` and reads the reply, whatever it says. A host refusing
/// a deadline waits as it does for any read.
async fn logout<V: ManagesieveRunIo>(io: Io<V>, handle: Handle) -> Result<()> {
    let text = "ManageSieve LOGOUT failed";
    let failed = |err| PimError::wrapped(PimErrorCode::Session, text, &err);
    debug!("send logout");
    io.write(handle, &[b"LOGOUT\r\n"]).await.map_err(failed)?;

    let reply = match io.read_timeout(handle, LOGOUT_TIMEOUT, |_| ()).await {
        Err(NetError::Failed(err)) if err.is::<NetTimeoutRefused>() => {
            io.read(handle, |_| ()).await
        }
        reply => reply,
    };

    reply.map_err(failed)
}

/// No capability: the scripts are reached through the ManageSieve
/// commands on the session alone (RFC 5804).
impl PimCapabilities for ManagesievePimConfig {
    const CAPABILITIES: &'static [(PimCapability, PimSupport)] = &[];
}

impl<V> PimMailboxList<V> for ManagesievePimConfig {}

impl<V> PimMailboxCreate<V> for ManagesievePimConfig {}

impl<V> PimMailboxRename<V> for ManagesievePimConfig {}

impl<V> PimMailboxDelete<V> for ManagesievePimConfig {}

impl<V> PimEnvelopeList<V> for ManagesievePimConfig {}

impl<V> PimEnvelopeSearch<V> for ManagesievePimConfig {}

impl<V> PimMessageGet<V> for ManagesievePimConfig {}

impl<V> PimSubmit<V> for ManagesievePimConfig {}

impl<V> PimMessageAdd<V> for ManagesievePimConfig {}

impl<V> PimMessageCopy<V> for ManagesievePimConfig {}

impl<V> PimMessageMove<V> for ManagesievePimConfig {}

impl<V> PimMessageTrash<V> for ManagesievePimConfig {}

impl<V> PimFlagWrite<V> for ManagesievePimConfig {}

impl<V> PimVacationGet<V> for ManagesievePimConfig {}

impl<V> PimVacationSet<V> for ManagesievePimConfig {}

#[cfg(test)]
mod tests {
    use core::{fmt, future::Future, pin::pin};

    use alloc::{collections::VecDeque, string::String, vec, vec::Vec};

    use io_free::{
        buffer::{Handle, ReadBuffer},
        io::Io,
        pump::{Pump, PumpState},
    };
    use io_net::{NetAnswer, NetOutput, NetRead, NetYield};
    use io_pim::{
        capability::{PimCapabilities, PimCapability, pim_capability_support},
        sasl::PimSasl,
        session::{PimSession, PimSessionOpen},
    };
    use secrecy::SecretString;

    use crate::{
        client::ManagesieveSession,
        coroutine::{Managesieve, ManagesieveOutput, ManagesieveYield},
        pim::*,
        session::{ManagesieveSessionOpenOptions, ManagesieveSessionTransport},
    };

    const IO: Io<Managesieve> = Io::new();

    /// A read of [`hand`] refused for the deadline it asks.
    const REFUSED: &[u8] = b"<refused>";

    /// A read of [`hand`] failing with the stream.
    const FAILED: &[u8] = b"<failed>";

    /// The greeting of a server offering PLAIN.
    const GREETING: &str = "\"IMPLEMENTATION\" \"x\"\r\n\"SASL\" \"PLAIN\"\r\nOK\r\n";

    /// A configuration over implicit TLS, authenticating `alice` with
    /// PLAIN.
    fn config() -> ManagesievePimConfig {
        ManagesievePimConfig {
            transport: ManagesieveSessionTransport::Tls {
                host: String::from("localhost"),
                port: 4190,
            },
            session: ManagesieveSessionOpenOptions::default(),
            sasl: Some(PimSasl::Plain {
                authzid: None,
                authcid: String::from("alice"),
            }),
        }
    }

    /// Runs `coroutine` over [`Managesieve`], each connect answered
    /// `Handle(0)`, each read the next of `reads`, then the end of the
    /// stream, a read asking a timeout timing out: its output and the lines
    /// it wrote, with a line in angle brackets for each connection and
    /// closing.
    fn hand<F: Future>(reads: &[&str], coroutine: F) -> (F::Output, Vec<String>) {
        let coroutine = pin!(coroutine);
        let mut buffer = ReadBuffer::new(1024, 64 * 1024);
        let mut pump = Pump::<Managesieve, _, _>::new(coroutine, &mut buffer);
        let mut reads = VecDeque::from_iter(reads.iter().map(|read| read.as_bytes()));
        let mut written = Vec::new();

        let output = loop {
            let (request, mut answer) = match pump.resume() {
                PumpState::Yielded { request, answer } => (request, answer),
                PumpState::Complete(output) => break output,
            };

            match request {
                ManagesieveYield::Net(NetYield::Connect(_)) => {
                    written.extend_from_slice(b"<connect>\r\n");
                    let output = NetOutput::Connect(Ok(Handle(0)));
                    answer.reply(ManagesieveOutput::Net(output));
                }
                ManagesieveYield::Net(NetYield::Write(params)) => {
                    written.extend_from_slice(&params.bytes);
                    answer.reply(ManagesieveOutput::Net(NetOutput::Write(Ok(()))));
                }
                ManagesieveYield::Net(NetYield::Read(params)) => {
                    let chunk = reads.pop_front();

                    if chunk == Some(REFUSED) {
                        assert!(params.timeout.is_some());
                        answer.fail::<NetRead>(NetError::failed(NetTimeoutRefused));
                        continue;
                    }

                    if chunk == Some(FAILED) {
                        answer.fail::<NetRead>(NetError::failed(fmt::Error));
                        continue;
                    }

                    if chunk.is_none() && params.timeout.is_some() {
                        answer.fail::<NetRead>(NetError::TimedOut);
                        continue;
                    }

                    let chunk = chunk.unwrap_or_default();
                    let spare = answer.spare(params.handle).expect("read buffer full");
                    spare[..chunk.len()].copy_from_slice(chunk);
                    answer.filled(params.handle, chunk.len());
                }
                ManagesieveYield::Net(NetYield::Close(_)) => {
                    written.extend_from_slice(b"<close>\r\n");
                    answer.reply(ManagesieveOutput::Net(NetOutput::Close(Ok(()))));
                }
                _ => panic!("a session asks no other request"),
            }
        };

        assert!(reads.is_empty(), "{} reads never asked", reads.len());
        let written = String::from_utf8(written).unwrap();
        let lines = written.split_terminator("\r\n").map(String::from).collect();
        (output, lines)
    }

    /// A router never picks it: it declares nothing, not even a message
    /// filing.
    #[test]
    fn it_serves_no_capability() {
        let rows = ManagesievePimConfig::CAPABILITIES;
        assert!(rows.is_empty());
        let file = pim_capability_support(rows, PimCapability::MessageFile);
        assert!(file.is_none());
    }

    /// The session authenticates with the secret given in clear, then
    /// reads the capabilities back, its stream left open.
    #[test]
    fn a_session_opens_with_the_secret_given_in_clear() {
        let reads = [GREETING, "OK\r\n", GREETING];
        let secret = Some(SecretString::from("secret"));
        let (opened, lines) = hand(&reads, config().session_open(IO, secret));
        let session = opened.unwrap();
        assert!(!session.is_lost());
        assert_eq!(vec![Handle(0)], session.handles());
        let auth = "AUTHENTICATE \"PLAIN\" \"AGFsaWNlAHNlY3JldA==\"";
        assert_eq!(vec!["<connect>", auth, "CAPABILITY"], lines);
    }

    /// A NO to AUTHENTICATE closes the stream and fails coded `secret`, so
    /// that the caller forgets the password.
    #[test]
    fn a_refused_authentication_fails_coded_secret() {
        let reads = [GREETING, "NO \"Authentication failed\"\r\n"];
        let secret = Some(SecretString::from("wrong"));
        let (opened, lines) = hand(&reads, config().session_open(IO, secret));
        let err = opened.unwrap_err();
        assert_eq!("secret", err.code.name());
        assert_eq!(Some(&String::from("<close>")), lines.last());
    }

    /// A refusal before any credential travels is no wrong secret: PLAIN
    /// over cleartext TCP fails coded `session`, the stream closed.
    #[test]
    fn a_failed_start_fails_coded_session() {
        let mut config = config();
        config.transport = ManagesieveSessionTransport::Tcp {
            host: String::from("localhost"),
            port: 4190,
        };
        let secret = Some(SecretString::from("secret"));
        let (opened, lines) = hand(&[GREETING], config.session_open(IO, secret));
        let err = opened.unwrap_err();
        assert_eq!("session", err.code.name());
        let text = "PLAIN SASL mechanism refuses to travel over a cleartext connection";
        assert_eq!(text, err.text);
        assert_eq!(vec!["<connect>", "<close>"], lines);
    }

    /// `LOGOUT` then the stream closed; a lost session only closes it.
    #[test]
    fn a_session_closes_with_logout_then_its_stream() {
        let session = ManagesieveSession {
            handle: Handle(0),
            lost: false,
        };
        let (closed, lines) = hand(&["OK\r\n"], config().session_close(IO, session));
        closed.unwrap();
        assert_eq!(vec!["LOGOUT", "<close>"], lines);

        let session = ManagesieveSession {
            handle: Handle(0),
            lost: true,
        };
        let (closed, lines) = hand(&[], config().session_close(IO, session));
        closed.unwrap();
        assert_eq!(vec!["<close>"], lines);
    }

    /// A server that never answers `LOGOUT` holds the closing for a time
    /// only, whatever the host waits for a reply.
    #[test]
    fn a_closing_does_not_wait_for_ever() {
        let session = ManagesieveSession {
            handle: Handle(0),
            lost: false,
        };
        let (closed, lines) = hand(&[], config().session_close(IO, session));
        let err = closed.unwrap_err();
        assert_eq!("ManageSieve LOGOUT failed", err.text);
        assert_eq!(vec!["Network request timed out"], err.sources);
        assert_eq!(vec!["LOGOUT", "<close>"], lines);
    }

    /// A host refusing a deadline reads the reply to `LOGOUT` under its own.
    #[test]
    fn a_closing_reads_on_a_host_without_deadlines() {
        let session = ManagesieveSession {
            handle: Handle(0),
            lost: false,
        };
        let reads = ["<refused>", "OK \"bye\"\r\n"];
        let (closed, lines) = hand(&reads, config().session_close(IO, session));
        closed.unwrap();
        assert_eq!(vec!["LOGOUT", "<close>"], lines);
    }

    /// A stream that failed is not read again: its next read could wait as
    /// long as the host does.
    #[test]
    fn a_closing_reads_a_failed_stream_once() {
        let session = ManagesieveSession {
            handle: Handle(0),
            lost: false,
        };
        let (closed, lines) = hand(&["<failed>"], config().session_close(IO, session));
        assert_eq!("ManageSieve LOGOUT failed", closed.unwrap_err().text);
        assert_eq!(vec!["LOGOUT", "<close>"], lines);
    }
}
