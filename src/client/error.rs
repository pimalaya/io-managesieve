//! # ManageSieve client error
//!
//! [`ManagesieveClientError`], the error of every command of the extension
//! traits, and the rule telling whether it lost the connection.

use core::{error::Error, fmt};

use io_net::NetError;

use crate::{
    rfc5804::{
        authenticate::ManagesieveAuthenticateError,
        getscript::ManagesieveScriptGetError,
        greeting::ManagesieveGreetingGetError,
        raw::ManagesieveRawError,
        response::{ManagesieveCompletion, ManagesieveStatus},
        starttls::ManagesieveStartTlsError,
    },
    send::{ManagesieveCommandError, ManagesieveCommandFailure, ManagesieveCommandSendError},
    session::ManagesieveSessionOpenError,
};

/// Errors returned by the commands of the extension traits.
#[derive(Debug)]
pub enum ManagesieveClientError {
    /// A command failed, one of those with no failure of their own: its
    /// `command` field names it.
    Command(ManagesieveCommandError),
    /// The greeting coroutine failed.
    Greeting(ManagesieveGreetingGetError),
    /// The STARTTLS coroutine failed.
    StartTls(ManagesieveStartTlsError),
    /// The AUTHENTICATE coroutine failed.
    Authenticate(ManagesieveAuthenticateError),
    /// The GETSCRIPT coroutine failed.
    ScriptGet(ManagesieveScriptGetError),
    /// The raw passthrough coroutine failed.
    Raw(ManagesieveRawError),
    /// The session-opening coroutine failed.
    SessionOpen(ManagesieveSessionOpenError),
    /// An earlier command lost the connection (see
    /// [`is_connection_lost`](Self::is_connection_lost)), so this one
    /// was refused unwritten: what is left of a response on the stream
    /// would answer it, or the session on it is over.
    ConnectionLost,
}

impl ManagesieveClientError {
    /// Whether no command may run on the stream again: the command left
    /// it out of step with the server, or ended the session on it.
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
    /// STARTTLS), a failed TLS upgrade, a request refused on a stream a
    /// dropped run left out of step (io-net's `NetOutOfStep`), and
    /// [`ConnectionLost`](Self::ConnectionLost) itself.
    ///
    /// The session ends on a BYE, whichever command it answered, the
    /// server closing the connection after it, and on an AUTHENTICATE the
    /// server accepted while the client refused its final answer
    /// ([`Unverified`]): the server holds a session the client did not
    /// verify.
    ///
    /// A NO read whole loses nothing, and neither does a refusal before
    /// any write, nor a mechanism refusing a challenge, the exchange
    /// cancelled. The raw passthrough returns a BYE in its response, not
    /// in an error: its caller reads the status.
    ///
    /// [`MAX_RESPONSE`]: crate::send::MAX_RESPONSE
    /// [`Unverified`]: ManagesieveAuthenticateError::Unverified
    pub fn is_connection_lost(&self) -> bool {
        use ManagesieveAuthenticateError as Auth;
        use ManagesieveGreetingGetError as Greeting;
        use ManagesieveSessionOpenError as Session;
        use ManagesieveStartTlsError as StartTls;

        let mut source: Option<&(dyn Error + 'static)> = Some(self);

        while let Some(err) = source {
            if err.is::<ManagesieveCommandSendError>() || err.is::<NetError>() {
                return true;
            }

            source = err.source();
        }

        let rejection = self.rejection();

        if rejection.is_some_and(|completion| completion.status == ManagesieveStatus::Bye) {
            return true;
        }

        match self {
            Self::ConnectionLost
            | Self::Raw(ManagesieveRawError::Send(_))
            | Self::SessionOpen(Session::Net(_)) => true,
            Self::Command(err) | Self::ScriptGet(ManagesieveScriptGetError::Command(err)) => {
                match &err.failure {
                    ManagesieveCommandFailure::Send(_) => true,
                    ManagesieveCommandFailure::Rejected(_) => false,
                }
            }
            Self::Greeting(err) | Self::SessionOpen(Session::Greeting(err)) => match err {
                Greeting::Injection | Greeting::Send(_) => true,
                Greeting::Rejected(_) => false,
            },
            Self::StartTls(err) | Self::SessionOpen(Session::StartTls(err)) => match err {
                StartTls::Injection | StartTls::Send(_) => true,
                StartTls::Rejected(_) => false,
            },
            Self::Authenticate(err) | Self::SessionOpen(Session::Authenticate(err)) => match err {
                Auth::InvalidChallenge
                | Auth::CancelFailed { .. }
                | Auth::Unverified(_)
                | Auth::ParseResponse(_)
                | Auth::Send(_) => true,
                Auth::Rejected(_)
                | Auth::UnsupportedMechanism(_)
                | Auth::UnexpectedOk
                | Auth::InvalidBase64
                | Auth::Anonymous(_)
                | Auth::External(_)
                | Auth::Login(_)
                | Auth::Plain(_)
                | Auth::Oauthbearer(_)
                | Auth::Xoauth2(_)
                | Auth::Random(_) => false,
                Auth::Capability(err) => match &err.failure {
                    ManagesieveCommandFailure::Send(_) => true,
                    ManagesieveCommandFailure::Rejected(_) => false,
                },
                #[cfg(feature = "cram-md5")]
                Auth::CramMd5(_) => false,
                #[cfg(feature = "scram")]
                Auth::Scram(_) => false,
            },
            Self::ScriptGet(ManagesieveScriptGetError::MissingScript)
            | Self::SessionOpen(
                Session::StartTlsOverTls
                | Session::StartTlsOverUnix
                | Session::StartTlsUnsupported
                | Session::CleartextAuth(_),
            ) => false,
            #[cfg(feature = "url")]
            Self::SessionOpen(Session::UrlMissingHost(_) | Session::UrlUnsupportedScheme(..)) => {
                false
            }
        }
    }

    /// The NO or BYE completion the server refused the command with, or a
    /// step of the session opening.
    fn rejection(&self) -> Option<&ManagesieveCompletion> {
        use ManagesieveAuthenticateError as Auth;
        use ManagesieveGreetingGetError as Greeting;
        use ManagesieveSessionOpenError as Session;
        use ManagesieveStartTlsError as StartTls;

        match self {
            Self::Command(err)
            | Self::ScriptGet(ManagesieveScriptGetError::Command(err))
            | Self::Authenticate(Auth::Capability(err))
            | Self::SessionOpen(Session::Authenticate(Auth::Capability(err))) => err.rejection(),
            Self::Greeting(Greeting::Rejected(completion))
            | Self::StartTls(StartTls::Rejected(completion))
            | Self::Authenticate(Auth::Rejected(completion))
            | Self::SessionOpen(
                Session::Greeting(Greeting::Rejected(completion))
                | Session::StartTls(StartTls::Rejected(completion))
                | Session::Authenticate(Auth::Rejected(completion)),
            ) => Some(completion),
            Self::Greeting(_)
            | Self::StartTls(_)
            | Self::Authenticate(_)
            | Self::ScriptGet(_)
            | Self::Raw(_)
            | Self::SessionOpen(_)
            | Self::ConnectionLost => None,
        }
    }
}

impl fmt::Display for ManagesieveClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Command(err) => fmt::Display::fmt(err, f),
            Self::Greeting(err) => fmt::Display::fmt(err, f),
            Self::StartTls(err) => fmt::Display::fmt(err, f),
            Self::Authenticate(err) => fmt::Display::fmt(err, f),
            Self::ScriptGet(err) => fmt::Display::fmt(err, f),
            Self::Raw(err) => fmt::Display::fmt(err, f),
            Self::SessionOpen(err) => fmt::Display::fmt(err, f),
            Self::ConnectionLost => {
                f.write_str("ManageSieve connection lost: reconnect before sending a command")
            }
        }
    }
}

impl Error for ManagesieveClientError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Command(err) => err.source(),
            Self::Greeting(err) => err.source(),
            Self::StartTls(err) => err.source(),
            Self::Authenticate(err) => err.source(),
            Self::ScriptGet(err) => err.source(),
            Self::Raw(err) => err.source(),
            Self::SessionOpen(err) => err.source(),
            Self::ConnectionLost => None,
        }
    }
}

impl From<ManagesieveCommandError> for ManagesieveClientError {
    fn from(err: ManagesieveCommandError) -> Self {
        Self::Command(err)
    }
}

impl From<ManagesieveGreetingGetError> for ManagesieveClientError {
    fn from(err: ManagesieveGreetingGetError) -> Self {
        Self::Greeting(err)
    }
}

impl From<ManagesieveStartTlsError> for ManagesieveClientError {
    fn from(err: ManagesieveStartTlsError) -> Self {
        Self::StartTls(err)
    }
}

impl From<ManagesieveAuthenticateError> for ManagesieveClientError {
    fn from(err: ManagesieveAuthenticateError) -> Self {
        Self::Authenticate(err)
    }
}

impl From<ManagesieveScriptGetError> for ManagesieveClientError {
    fn from(err: ManagesieveScriptGetError) -> Self {
        Self::ScriptGet(err)
    }
}

impl From<ManagesieveRawError> for ManagesieveClientError {
    fn from(err: ManagesieveRawError) -> Self {
        Self::Raw(err)
    }
}

impl From<ManagesieveSessionOpenError> for ManagesieveClientError {
    fn from(err: ManagesieveSessionOpenError) -> Self {
        Self::SessionOpen(err)
    }
}

#[cfg(test)]
mod tests {
    use core::error::Error;

    use alloc::{
        boxed::Box,
        format,
        string::{String, ToString},
        vec,
        vec::Vec,
    };

    use io_net::{NetError, NetOutOfStep};
    use io_random::RandomError;
    #[cfg(feature = "scram")]
    use io_sasl::rfc5802::SaslScramError;
    use io_sasl::{mechanism::SaslMechanism, rfc4616::plain::SaslPlainError};

    use crate::{
        client::error::ManagesieveClientError,
        rfc5804::{
            authenticate::ManagesieveAuthenticateError,
            getscript::ManagesieveScriptGetError,
            greeting::ManagesieveGreetingGetError,
            raw::ManagesieveRawError,
            response::{
                ManagesieveCompletion, ManagesieveResponseCode, ManagesieveResponseParseError,
                ManagesieveStatus,
            },
            starttls::ManagesieveStartTlsError,
        },
        send::{ManagesieveCommandError, ManagesieveCommandFailure, ManagesieveCommandSendError},
        session::ManagesieveSessionOpenError,
    };

    /// Which failures leave the stream out of step or end the session,
    /// whichever command they reached, and which leave it between two
    /// responses of a session still open.
    #[test]
    fn the_connection_is_lost_out_of_step_or_closed_only() {
        let noop = |failure| {
            ManagesieveClientError::from(ManagesieveCommandError {
                command: "NOOP",
                failure,
            })
        };
        let send = |err| noop(ManagesieveCommandFailure::Send(err));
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

        let lost = vec![
            send(ManagesieveCommandSendError::Eof),
            send(ManagesieveCommandSendError::ResponseTooLarge),
            send(ManagesieveCommandSendError::ParseResponse(parse)),
            send(ManagesieveCommandSendError::Net(NetError::TimedOut)),
            send(ManagesieveCommandSendError::Net(NetError::failed(
                NetOutOfStep,
            ))),
            ManagesieveClientError::from(cancel),
            ManagesieveClientError::from(ManagesieveAuthenticateError::InvalidChallenge),
            ManagesieveClientError::from(ManagesieveSessionOpenError::from(
                ManagesieveAuthenticateError::Capability(ManagesieveCommandError {
                    command: "CAPABILITY",
                    failure: ManagesieveCommandFailure::Send(ManagesieveCommandSendError::Eof),
                }),
            )),
            ManagesieveClientError::from(ManagesieveStartTlsError::Injection),
            ManagesieveClientError::from(ManagesieveGreetingGetError::Injection),
            ManagesieveClientError::from(ManagesieveSessionOpenError::Net(NetError::Interrupted)),
            ManagesieveClientError::ConnectionLost,
            noop(ManagesieveCommandFailure::Rejected(completion(
                ManagesieveStatus::Bye,
            ))),
            ManagesieveClientError::from(ManagesieveGreetingGetError::Send(
                ManagesieveCommandSendError::Eof,
            )),
            ManagesieveClientError::from(ManagesieveStartTlsError::Send(
                ManagesieveCommandSendError::Eof,
            )),
            ManagesieveClientError::from(ManagesieveRawError::Send(
                ManagesieveCommandSendError::Eof,
            )),
        ];

        #[cfg(feature = "scram")]
        let lost = {
            let mut lost = lost;
            let mismatch =
                ManagesieveAuthenticateError::Scram(SaslScramError::ServerSignatureMismatch);
            let unverified = ManagesieveAuthenticateError::Unverified(Box::new(mismatch));
            lost.push(ManagesieveClientError::from(unverified));
            lost
        };

        for err in lost {
            assert!(err.is_connection_lost(), "{err:?}");
        }

        for err in [
            noop(ManagesieveCommandFailure::Rejected(completion(
                ManagesieveStatus::No,
            ))),
            ManagesieveClientError::from(plain()),
            ManagesieveClientError::from(ManagesieveAuthenticateError::UnexpectedOk),
            ManagesieveClientError::from(ManagesieveAuthenticateError::UnsupportedMechanism(
                SaslMechanism::Gssapi,
            )),
            ManagesieveClientError::from(ManagesieveAuthenticateError::Rejected(completion(
                ManagesieveStatus::No,
            ))),
            ManagesieveClientError::from(ManagesieveSessionOpenError::StartTlsUnsupported),
            ManagesieveClientError::from(ManagesieveGreetingGetError::Rejected(completion(
                ManagesieveStatus::No,
            ))),
            ManagesieveClientError::from(ManagesieveStartTlsError::Rejected(completion(
                ManagesieveStatus::No,
            ))),
            ManagesieveClientError::from(ManagesieveScriptGetError::MissingScript),
            ManagesieveClientError::from(ManagesieveSessionOpenError::StartTlsOverTls),
            ManagesieveClientError::from(ManagesieveSessionOpenError::StartTlsOverUnix),
            ManagesieveClientError::from(ManagesieveSessionOpenError::CleartextAuth(
                SaslMechanism::Plain,
            )),
            ManagesieveClientError::from(ManagesieveAuthenticateError::Random(
                RandomError::Unavailable,
            )),
        ] {
            assert!(!err.is_connection_lost(), "{err:?}");
        }
    }

    /// Every command with no failure of its own, GETSCRIPT and the
    /// capabilities AUTHENTICATE reads back, each refused with a NO, ended
    /// by a BYE, then failing on its read: the failure names its command,
    /// says each level of its chain once, and loses the connection on the
    /// BYE and on the failed read only.
    #[test]
    fn a_failed_command_names_itself_and_says_each_level_once() {
        const COMMANDS: [&str; 12] = [
            "CAPABILITY",
            "LOGOUT",
            "NOOP",
            "UNAUTHENTICATE",
            "HAVESPACE",
            "LISTSCRIPTS",
            "GETSCRIPT",
            "PUTSCRIPT",
            "CHECKSCRIPT",
            "SETACTIVE",
            "DELETESCRIPT",
            "RENAMESCRIPT",
        ];

        fn completion(status: ManagesieveStatus, text: &str) -> ManagesieveCompletion {
            ManagesieveCompletion {
                status,
                code: (status == ManagesieveStatus::No).then_some(ManagesieveResponseCode::Active),
                text: Some(String::from(text)),
            }
        }

        /// A failure, the levels of its chain, and whether it loses the
        /// connection.
        type Case = (
            fn() -> ManagesieveCommandFailure,
            &'static [&'static str],
            bool,
        );

        let cases: [Case; 3] = [
            (
                || ManagesieveCommandFailure::Rejected(completion(ManagesieveStatus::No, "in use")),
                &[": NO (ACTIVE) in use"],
                false,
            ),
            (
                || {
                    ManagesieveCommandFailure::Rejected(completion(
                        ManagesieveStatus::Bye,
                        "shutting down",
                    ))
                },
                &[": BYE shutting down"],
                true,
            ),
            (
                || {
                    ManagesieveCommandFailure::Send(ManagesieveCommandSendError::Net(
                        NetError::TimedOut,
                    ))
                },
                &[
                    "",
                    "ManageSieve command failed",
                    "Network request timed out",
                ],
                true,
            ),
        ];

        for (failure, levels, lost) in cases {
            let error = |command| ManagesieveCommandError {
                command,
                failure: failure(),
            };

            let mut errs: Vec<(ManagesieveClientError, &str)> = COMMANDS
                .iter()
                .map(|&command| {
                    let err = match command {
                        "GETSCRIPT" => ManagesieveScriptGetError::Command(error(command)).into(),
                        command => error(command).into(),
                    };

                    (err, command)
                })
                .collect();

            errs.push((
                ManagesieveAuthenticateError::Capability(error("CAPABILITY")).into(),
                "CAPABILITY",
            ));

            for (err, command) in errs {
                let mut expected = vec![format!("ManageSieve {command} failed{}", levels[0])];
                expected.extend(levels[1..].iter().map(ToString::to_string));

                let mut chain = Vec::new();
                let mut level: Option<&dyn Error> = Some(&err);

                while let Some(err) = level {
                    chain.push(err.to_string());
                    level = err.source();
                }

                assert_eq!(chain, expected);
                assert_eq!(err.is_connection_lost(), lost, "{err:?}");
            }
        }
    }
}
