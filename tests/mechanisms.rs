//! # SASL mechanisms
//!
//! Every mechanism the build carries, against the name it goes out
//! under.
//!
//! `rfc5804::authenticate` dispatches on a dozen near-identical arms,
//! each of which typechecks against its own credentials, so no compiler
//! catches two of them landing on the same mechanism. What a walk over
//! all of them catches is exactly that, which is why this is one table
//! rather than a test per mechanism.

#![cfg(feature = "client")]

extern crate alloc;

mod scripted;

use std::pin::pin;

use io_free::{
    buffer::{Handle, ReadBuffer},
    io::Io,
    pump::{Pump, PumpState},
};
use io_managesieve::{
    coroutine::{Managesieve, ManagesieveYield},
    rfc5804::authenticate::{ManagesieveAuthenticateOptions, managesieve_authenticate},
};
use io_net::{NetWriteParams, NetYield};
use io_sasl::{
    login::SaslLoginCreds, mechanism::Sasl, rfc4422::external::SaslExternalCreds,
    rfc4505::anonymous::SaslAnonymousCreds, rfc4616::plain::SaslPlainCreds,
    rfc5801::SaslGs2ChannelBinding, rfc7628::oauthbearer::SaslOauthbearerCreds,
    xoauth2::SaslXoauth2Creds,
};
use secrecy::SecretString;

#[cfg(feature = "cram-md5")]
use io_sasl::rfc2195::cram_md5::SaslCramMd5Creds;
#[cfg(feature = "scram")]
use io_sasl::rfc5802::SaslScramCreds;

#[test]
fn every_mechanism_goes_out_under_the_name_it_is_registered_with() {
    let mut named: Vec<&str> = Vec::new();

    for sasl in vocabulary() {
        let expected = sasl.mechanism().as_str();

        assert!(
            !named.contains(&expected),
            "{expected} is claimed by two credential types"
        );

        named.push(expected);

        let opts = ManagesieveAuthenticateOptions {
            initial_response: true,
            ..Default::default()
        };

        let line = String::from_utf8(command(sasl, opts)).expect("utf8 command");

        assert!(
            line.starts_with(&format!("AUTHENTICATE \"{expected}\"")),
            "{expected} went out as {line:?}"
        );
    }
}

/// LOGIN prompts for the username, so RFC 5804 section 2.1 forbids an
/// initial response even though io-sasl computes that username without
/// a challenge. CRAM-MD5 is server-first outright.
#[test]
fn a_server_first_mechanism_sends_no_initial_response() {
    let opts = ManagesieveAuthenticateOptions {
        initial_response: true,
        ..Default::default()
    };

    for (sasl, expected) in server_first() {
        let bytes = command(sasl, opts.clone());

        assert_eq!(String::from_utf8(bytes).unwrap(), expected);
    }
}

/// The AUTHENTICATE command the exchange of `sasl` writes first.
fn command(sasl: Sasl, opts: ManagesieveAuthenticateOptions) -> Vec<u8> {
    let io = Io::<Managesieve>::new();
    let auth = pin!(managesieve_authenticate(io, Handle(0), sasl, opts));
    let mut pump = Pump::<Managesieve, _, _>::new(auth, ReadBuffer::new(4096, 4096));

    match pump.resume() {
        PumpState::Yielded {
            request: ManagesieveYield::Net(NetYield::Write(NetWriteParams { bytes, .. })),
            answer,
        } => {
            drop(answer);
            bytes
        }
        PumpState::Yielded { .. } => panic!("expected a write"),
        PumpState::Complete(output) => panic!("expected a write, got {output:?}"),
    }
}

/// Every mechanism this build carries credentials for.
fn vocabulary() -> Vec<Sasl> {
    let mut vocabulary: Vec<Sasl> = vec![
        SaslAnonymousCreds { message: None }.into(),
        SaslExternalCreds { authzid: None }.into(),
        SaslLoginCreds {
            username: "alice".into(),
            password: SecretString::from("pencil"),
        }
        .into(),
        SaslPlainCreds {
            authzid: None,
            authcid: "alice".into(),
            passwd: SecretString::from("pencil"),
        }
        .into(),
        SaslOauthbearerCreds {
            username: "alice@localhost".into(),
            host: "localhost".into(),
            port: 4190,
            token: SecretString::from("vF9dft4qmT"),
        }
        .into(),
        SaslXoauth2Creds {
            username: "alice@localhost".into(),
            token: SecretString::from("vF9dft4qmT"),
        }
        .into(),
    ];

    vocabulary.extend(cram_md5());
    vocabulary.extend(scram());
    vocabulary
}

/// The mechanisms that speak second, with the bare command they send.
fn server_first() -> Vec<(Sasl, &'static str)> {
    let mut mechanisms: Vec<(Sasl, &'static str)> = vec![(
        SaslLoginCreds {
            username: "alice".into(),
            password: SecretString::from("pencil"),
        }
        .into(),
        "AUTHENTICATE \"LOGIN\"\r\n",
    )];

    mechanisms.extend(
        cram_md5()
            .into_iter()
            .map(|sasl| (sasl, "AUTHENTICATE \"CRAM-MD5\"\r\n")),
    );

    mechanisms
}

#[cfg(feature = "cram-md5")]
fn cram_md5() -> Vec<Sasl> {
    vec![
        SaslCramMd5Creds {
            username: "alice".into(),
            secret: SecretString::from("pencil"),
        }
        .into(),
    ]
}

#[cfg(not(feature = "cram-md5"))]
fn cram_md5() -> Vec<Sasl> {
    Vec::new()
}

#[cfg(feature = "scram")]
fn scram() -> Vec<Sasl> {
    let creds = || SaslScramCreds {
        username: "alice".into(),
        password: SecretString::from("pencil"),
        nonce: b"fyko+d2lbbFgONRv9qkxdawL".to_vec(),
        channel_binding: SaslGs2ChannelBinding::Unsupported,
    };

    vec![
        Sasl::ScramSha1(creds()),
        Sasl::ScramSha256(creds()),
        Sasl::ScramSha512(creds()),
    ]
}

#[cfg(not(feature = "scram"))]
fn scram() -> Vec<Sasl> {
    let _ = SaslGs2ChannelBinding::Unsupported;
    Vec::new()
}

mod authenticate {
    use core::{error::Error, future::Future};

    use alloc::{
        format,
        string::{String, ToString},
        vec::Vec,
    };

    use io_free::io::Io;
    use io_managesieve::{
        coroutine::Managesieve,
        rfc5804::{
            authenticate::*,
            capability::ManagesieveCapabilities,
            response::{ManagesieveResponseCode, ManagesieveStatus},
        },
        send::{ManagesieveCommandSendError, managesieve_response_read},
    };
    #[cfg(feature = "cram-md5")]
    use io_sasl::rfc2195::cram_md5::SaslCramMd5Creds;
    use io_sasl::{
        login::SaslLoginCreds,
        mechanism::{Sasl, SaslMechanism},
        rfc4616::plain::{SaslPlainCreds, SaslPlainError},
        rfc4752::gssapi::SaslGssapiCreds,
    };
    use secrecy::SecretString;

    use crate::scripted::{HANDLE, Step::*, run, script};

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

    /// The empty challenge and a completion arrive in one read: the
    /// completion was sent before the client response it would answer, so
    /// it answers nothing and is skipped, and the exchange reads the one
    /// sent after the response.
    #[test]
    fn a_read_carrying_more_than_one_line_is_drained_before_asking_for_another() {
        let steps = [
            Write(b"AUTHENTICATE \"PLAIN\"\r\n"),
            Read(b"\"\"\r\nOK \"early\"\r\n"),
            Write(PLAIN_RESPONSE),
            Read(b"NO \"real\"\r\n"),
        ];
        let err = script(auth(plain(), Default::default()), &steps).unwrap_err();

        assert!(
            matches!(&err, ManagesieveAuthenticateError::Rejected(completion) if completion.text.as_deref() == Some("real")),
            "{err:?}"
        );
    }

    /// An OK buffered behind the username challenge was sent before the
    /// username: it cannot end the exchange, which goes on to the
    /// password.
    #[test]
    fn a_completion_buffered_with_a_challenge_answers_no_client_response() {
        let steps = [
            Write(b"AUTHENTICATE \"LOGIN\"\r\n"),
            Read(b"\"VXNlcm5hbWU6\"\r\nOK\r\n"),
            Write(b"\"YWxpY2U=\"\r\n"),
            Read(b"\"UGFzc3dvcmQ6\"\r\n"),
            Write(b"\"c2VjcmV0\"\r\n"),
            Read(b"OK\r\n"),
        ];
        script(auth(login(), Default::default()), &steps).unwrap();
    }

    /// A BYE read before a client response closed the session: the
    /// exchange ends on it without writing the response.
    #[test]
    fn a_bye_read_before_a_client_response_ends_the_exchange() {
        let steps = [
            Write(b"AUTHENTICATE \"PLAIN\"\r\n"),
            Read(b"\"\"\r\nBYE \"shutting down\"\r\n"),
        ];
        let err = script(auth(plain(), Default::default()), &steps).unwrap_err();

        assert!(
            matches!(&err, ManagesieveAuthenticateError::Rejected(completion) if completion.status == ManagesieveStatus::Bye),
            "{err:?}"
        );
    }

    /// A BYE read before the command closed the session: the exchange
    /// ends on it without writing the command.
    #[test]
    fn a_bye_read_before_the_command_ends_the_exchange() {
        let steps = [Read(b"OK\r\nBYE \"shutting down\"\r\n")];
        let exchange = async {
            managesieve_response_read(IO, HANDLE).await.unwrap();
            auth(plain(), inline()).await
        };
        let err = script(exchange, &steps).unwrap_err();

        assert!(
            matches!(&err, ManagesieveAuthenticateError::Rejected(completion) if completion.status == ManagesieveStatus::Bye),
            "{err:?}"
        );
    }

    /// CRAM-MD5 speaks second: an OK before its challenge ends an
    /// exchange in which the client proved nothing.
    #[cfg(feature = "cram-md5")]
    #[test]
    fn cram_md5_refuses_an_ok_before_its_challenge() {
        let creds = SaslCramMd5Creds {
            username: String::from("alice"),
            secret: SecretString::from("secret"),
        };
        let steps = [Write(b"AUTHENTICATE \"CRAM-MD5\"\r\n"), Read(b"OK\r\n")];
        let err = script(auth(creds, inline()), &steps).unwrap_err();

        assert!(
            matches!(err, ManagesieveAuthenticateError::UnexpectedOk),
            "{err:?}"
        );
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

    /// A failed cancellation names the failure it followed and returns
    /// why it failed as its source, printing neither twice.
    #[test]
    fn an_unanswered_cancellation_says_each_level_once() {
        let steps = [
            Write(AUTH_PLAIN),
            Read(b"\"\"\r\n"),
            Write(b"\"*\"\r\n"),
            Read(b""),
        ];
        let err = script(auth(plain(), inline()), &steps).unwrap_err();

        let mut chain = Vec::new();
        let mut level: Option<&dyn Error> = Some(&err);

        while let Some(err) = level {
            chain.push(err.to_string());
            level = err.source();
        }

        assert_eq!(
            chain,
            [
                "ManageSieve AUTHENTICATE failed, and the cancellation failed",
                "Reached unexpected EOF on ManageSieve stream",
            ]
        );
    }

    /// A connection dying under the cancellation still reports the
    /// failure that caused it, and says the stream is out of step.
    #[test]
    fn an_unanswered_cancellation_returns_the_mechanism_error() {
        let steps = [
            Write(AUTH_PLAIN),
            Read(b"\"\"\r\n"),
            Write(b"\"*\"\r\n"),
            Read(b""),
        ];
        let err = script(auth(plain(), inline()), &steps).unwrap_err();

        let ManagesieveAuthenticateError::CancelFailed { failure, cause } = err else {
            panic!("expected CancelFailed, got {err:?}");
        };

        assert!(matches!(
            *failure,
            ManagesieveAuthenticateError::Plain(SaslPlainError::UnexpectedChallenge)
        ));
        assert!(matches!(cause, ManagesieveCommandSendError::Eof));
    }

    /// A completion read before the `"*"` is written cannot be its reply:
    /// the cancellation reads the one sent after it.
    #[test]
    fn a_line_read_before_the_cancellation_is_not_its_reply() {
        let steps = [
            Write(AUTH_PLAIN),
            Read(b"\"\"\r\nNO \"early\"\r\n"),
            Write(b"\"*\"\r\n"),
            Read(b"NO \"aborted\"\r\n"),
        ];
        let run = run(auth(plain(), inline()), &steps);

        assert!(matches!(
            run.output,
            Err(ManagesieveAuthenticateError::Plain(
                SaslPlainError::UnexpectedChallenge
            ))
        ));
        assert!(run.unread.is_empty());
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

    /// A final SASL response that is not base64 fails an exchange the
    /// server accepted: nothing is left to cancel, and the error says so.
    #[test]
    fn a_final_answer_not_decoded_says_the_server_accepted() {
        let steps = [Write(AUTH_PLAIN), Read(b"OK (SASL \"not base64!!\")\r\n")];
        let err = script(auth(plain(), inline()), &steps).unwrap_err();

        assert_eq!(
            err.to_string(),
            "ManageSieve AUTHENTICATE failed: invalid base64 in server challenge, \
             after the server accepted the exchange"
        );
        assert!(err.source().is_none(), "{err:?}");
    }

    /// The exchange of RFC 7677 section 3, its OK carrying a signature
    /// that does not verify: the mechanism's failure is told apart from
    /// one cancelled, each level said once.
    #[cfg(feature = "scram")]
    #[test]
    fn a_wrong_server_signature_says_the_server_accepted() {
        use base64::{Engine, engine::general_purpose::STANDARD as base64};
        use io_sasl::{rfc5801::SaslGs2ChannelBinding, rfc5802::SaslScramCreds};

        let creds = SaslScramCreds {
            username: String::from("user"),
            password: SecretString::from("pencil"),
            nonce: b"rOprNGfwEbeRWgbNEkqO".to_vec(),
            channel_binding: SaslGs2ChannelBinding::Unsupported,
        };

        let client_first = format!(
            "AUTHENTICATE \"SCRAM-SHA-256\" \"{}\"\r\n",
            base64.encode("n,,n=user,r=rOprNGfwEbeRWgbNEkqO")
        );
        let server_first = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,\
                            s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
        let server_first = format!("\"{}\"\r\n", base64.encode(server_first));
        let client_final = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,\
                            p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
        let client_final = format!("\"{}\"\r\n", base64.encode(client_final));
        let signature = format!("v={}", base64.encode([0; 32]));
        let ok = format!("OK (SASL \"{}\")\r\n", base64.encode(signature));

        let steps = [
            Write(client_first.as_bytes()),
            Read(server_first.as_bytes()),
            Write(client_final.as_bytes()),
            Read(ok.as_bytes()),
        ];
        let err = script(auth(Sasl::ScramSha256(creds), inline()), &steps).unwrap_err();

        let mut chain = Vec::new();
        let mut level: Option<&dyn Error> = Some(&err);

        while let Some(err) = level {
            chain.push(err.to_string());
            level = err.source();
        }

        assert_eq!(
            chain,
            [
                "ManageSieve AUTHENTICATE failed, after the server accepted the exchange",
                "SASL SCRAM failed: server signature mismatch",
            ]
        );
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
    fn an_unsupported_mechanism_fails_before_writing() {
        let creds = SaslGssapiCreds {
            token: b"token".to_vec(),
        };
        let err = script(auth(creds, Default::default()), &[]).unwrap_err();

        assert!(matches!(
            err,
            ManagesieveAuthenticateError::UnsupportedMechanism(SaslMechanism::Gssapi)
        ));
        assert_eq!(
            err.to_string(),
            "ManageSieve AUTHENTICATE failed: GSSAPI mechanism is not supported by this crate"
        );
    }

    /// The exchange published in RFC 7677 section 3, base64 as
    /// ManageSieve carries it. The server-final rides in the SASL response
    /// code, the round trip RFC 5804 section 2.1 lets a server save, and a
    /// mutual mechanism still has to be given it before the exchange is
    /// closed.
    #[cfg(feature = "scram")]
    #[test]
    fn scram_runs_its_whole_exchange_and_verifies_the_server() {
        use io_sasl::{rfc5801::SaslGs2ChannelBinding, rfc5802::SaslScramCreds};

        const CLIENT_FIRST: &str = "biwsbj11c2VyLHI9ck9wck5HZndFYmVSV2diTkVrcU8=";
        const SERVER_FIRST: &str = "cj1yT3ByTkdmd0ViZVJXZ2JORWtxTyVodllEcFdVYTJSYVRDQWZ1eEZJbGopaE5sRiRrMCxzPVcyMlphSjBTTlk3c29Fc1VFamI2Z1E9PSxpPTQwOTY=";
        const CLIENT_FINAL: &str = "Yz1iaXdzLHI9ck9wck5HZndFYmVSV2diTkVrcU8laHZZRHBXVWEyUmFUQ0FmdXhGSWxqKWhObEYkazAscD1kSHpiWmFwV0lrNGpVaE4rVXRlOXl0YWc5empmTUhnc3FtbWl6N0FuZFZRPQ==";
        const SERVER_FINAL: &str =
            "dj02cnJpVFJCaTIzV3BSUi93dHVwK21NaFVaVW4vZEI1bkxUSlJzamw5NUc0PQ==";

        let creds = SaslScramCreds {
            username: String::from("user"),
            password: SecretString::from("pencil"),
            nonce: b"rOprNGfwEbeRWgbNEkqO".to_vec(),
            channel_binding: SaslGs2ChannelBinding::Unsupported,
        };

        let client_first = format!("AUTHENTICATE \"SCRAM-SHA-256\" \"{CLIENT_FIRST}\"\r\n");
        let server_first = format!("\"{SERVER_FIRST}\"\r\n");
        let client_final = format!("\"{CLIENT_FINAL}\"\r\n");
        let ok = format!("OK (SASL \"{SERVER_FINAL}\")\r\n");

        let steps = [
            Write(client_first.as_bytes()),
            Read(server_first.as_bytes()),
            Write(client_final.as_bytes()),
            Read(ok.as_bytes()),
        ];

        script(auth(Sasl::ScramSha256(creds), inline()), &steps).unwrap();
    }

    /// A success reply cannot stand in for a proof the server never gave,
    /// which is the whole point of mutual authentication.
    #[cfg(feature = "scram")]
    #[test]
    fn scram_refuses_an_exchange_that_ended_before_it_verified_anything() {
        use io_sasl::{rfc5801::SaslGs2ChannelBinding, rfc5802::SaslScramCreds};

        const CLIENT_FIRST: &str = "biwsbj11c2VyLHI9ck9wck5HZndFYmVSV2diTkVrcU8=";

        let creds = SaslScramCreds {
            username: String::from("user"),
            password: SecretString::from("pencil"),
            nonce: b"rOprNGfwEbeRWgbNEkqO".to_vec(),
            channel_binding: SaslGs2ChannelBinding::Unsupported,
        };

        let client_first = format!("AUTHENTICATE \"SCRAM-SHA-256\" \"{CLIENT_FIRST}\"\r\n");
        let steps = [
            Write(client_first.as_bytes()),
            Read(b"OK \"Logged in.\"\r\n"),
        ];
        let err = script(auth(Sasl::ScramSha256(creds), inline()), &steps).unwrap_err();

        let mut level: Option<&dyn Error> = Some(&err);
        let mut named = false;

        while let Some(err) = level {
            named |= err.to_string().contains("server signature");
            level = err.source();
        }

        assert!(named, "{err:?}");
    }

    /// Each SCRAM profile given an empty client nonce draws one from the
    /// host's random bytes before anything is written: 18 of them in
    /// base64, which the client-first-message carries.
    #[cfg(feature = "scram")]
    #[test]
    fn an_empty_scram_nonce_is_drawn_from_the_host() {
        use base64::{Engine, engine::general_purpose::STANDARD as base64};
        use io_sasl::{rfc5801::SaslGs2ChannelBinding, rfc5802::SaslScramCreds};

        let creds = || SaslScramCreds {
            username: String::from("user"),
            password: SecretString::from("pencil"),
            nonce: Vec::new(),
            channel_binding: SaslGs2ChannelBinding::Unsupported,
        };
        let client_first = base64.encode("n,,n=user,r=AAECAwQFBgcICQoLDA0ODxAR");

        for (sasl, name) in [
            (Sasl::ScramSha1(creds()), "SCRAM-SHA-1"),
            (Sasl::ScramSha256(creds()), "SCRAM-SHA-256"),
            (Sasl::ScramSha512(creds()), "SCRAM-SHA-512"),
        ] {
            let command = format!("AUTHENTICATE \"{name}\" \"{client_first}\"\r\n");
            let steps = [Write(command.as_bytes()), Read(b"NO \"denied\"\r\n")];
            let err = script(auth(sasl, inline()), &steps).unwrap_err();

            assert!(
                matches!(err, ManagesieveAuthenticateError::Rejected(_)),
                "{name}: {err:?}"
            );
        }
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
