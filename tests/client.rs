//! # Commands on a catalogue
//!
//! The commands of `ManagesieveRun` and `ManagesieveRunAsync` on test
//! catalogues over the scripted net and random modules: the stream closed
//! when the opening fails, which failures lose the session and how a lost
//! one refuses the next command unwritten, a random module failing, a run
//! dropped mid-command, the async catalogue.

#![cfg(feature = "client")]

mod scripted;

use core::error::Error;

use std::{
    future::Future,
    panic::{self, AssertUnwindSafe},
    pin::pin,
    task::{Context, Poll, Waker},
};

use io_managesieve::{
    client::{
        ManagesieveRun, ManagesieveRunAsync, ManagesieveSession, error::ManagesieveClientError,
    },
    rfc5804::{
        authenticate::{ManagesieveAuthenticateError, ManagesieveAuthenticateOptions},
        response::ManagesieveStatus,
    },
    send::{ManagesieveCommandError, ManagesieveCommandFailure, ManagesieveCommandSendError},
    session::{
        ManagesieveSessionOpenError, ManagesieveSessionOpenOptions, ManagesieveSessionTransport,
    },
};
use io_net::{NetError, NetOutOfStep, connect::NetEndpoint};
use io_random::RandomError;
use io_sasl::{
    mechanism::{Sasl, SaslMechanism},
    rfc4616::plain::SaslPlainCreds,
};

use crate::scripted::{HANDLE, Step, Step::*};

const AUTH_PLAIN: &[u8] = b"AUTHENTICATE \"PLAIN\" \"AGFsaWNlAHNlY3JldA==\"\r\n";

mod blocking {
    use io_free::app;

    app! {
        net: crate::scripted::net;
        random: crate::scripted::random;
    }
}

mod futures {
    use io_free::app_async;

    app_async! {
        net: crate::scripted::net;
        random: crate::scripted::random;
    }
}

/// A failed write leaves part of its command on the wire: the session is
/// lost, and the command after it refused unwritten.
#[test]
fn a_failed_write_loses_the_session() {
    let (mut app, mut session) = open([Fail(NetError::TimedOut)]);

    let err = app
        .managesieve_script_put(&mut session, "big", b"#")
        .unwrap_err();

    assert!(
        matches!(
            err,
            ManagesieveClientError::Command(ManagesieveCommandError {
                command: "PUTSCRIPT",
                failure: ManagesieveCommandFailure::Send(ManagesieveCommandSendError::Net(
                    NetError::TimedOut
                )),
            })
        ),
        "{err:?}"
    );
    assert!(session.lost);

    let next = app.managesieve_noop(&mut session, None);
    assert!(
        matches!(next, Err(ManagesieveClientError::ConnectionLost)),
        "{next:?}"
    );
    app.modules.net.done();
}

/// A command failing at its read deadline leaves its response on the
/// wire, which would answer the next command: that one is refused
/// unwritten.
#[test]
fn a_timed_out_response_answers_no_later_command() {
    let (mut app, mut session) = open([Write(b"LISTSCRIPTS\r\n"), Fail(NetError::TimedOut)]);

    let err = app.managesieve_script_list(&mut session).unwrap_err();
    assert!(format!("{err:?}").contains("TimedOut"), "{err:?}");
    assert!(err.is_connection_lost(), "{err:?}");

    let deleted = app.managesieve_script_delete(&mut session, "x");
    assert!(
        matches!(deleted, Err(ManagesieveClientError::ConnectionLost)),
        "{deleted:?}"
    );
    app.modules.net.done();
}

/// A line that does not lex stays in the buffer, and would fail every
/// later command after writing it: those are refused unwritten.
#[test]
fn a_malformed_line_fails_no_later_command() {
    let (mut app, mut session) = open([Write(b"NOOP\r\n"), Read(b"OK \"unterminated\r\n")]);

    let err = app.managesieve_noop(&mut session, None).unwrap_err();
    assert!(err.is_connection_lost(), "{err:?}");

    let again = app.managesieve_noop(&mut session, None);
    assert!(
        matches!(again, Err(ManagesieveClientError::ConnectionLost)),
        "{again:?}"
    );
    app.modules.net.done();
}

/// A cancellation whose reply was not read whole leaves the stream
/// inside it: the commands after it are refused unwritten.
#[test]
fn an_unread_cancellation_reply_fails_every_later_command() {
    let (mut app, mut session) = open([
        Write(AUTH_PLAIN),
        Read(b"\"\"\r\n"),
        Write(b"\"*\"\r\n"),
        Read(b"NO \"abort"),
        Fail(NetError::TimedOut),
    ]);

    let authenticated = app.managesieve_authenticate(&mut session, plain(), inline());
    let err = authenticated.unwrap_err();
    assert!(err.is_connection_lost(), "{err:?}");

    let again = app.managesieve_noop(&mut session, None);
    assert!(
        matches!(again, Err(ManagesieveClientError::ConnectionLost)),
        "{again:?}"
    );
    app.modules.net.done();
}

/// A NO read whole, even one ending an AUTHENTICATE cancelled properly,
/// leaves the stream between two responses: the next command runs.
#[test]
fn a_refusal_read_whole_keeps_the_connection() {
    let (mut app, mut session) = open([
        Write(b"DELETESCRIPT \"x\"\r\n"),
        Read(b"NO (NONEXISTENT) \"no such script\"\r\n"),
        Write(b"NOOP\r\n"),
        Read(b"OK\r\n"),
    ]);

    let err = app
        .managesieve_script_delete(&mut session, "x")
        .unwrap_err();
    assert!(!err.is_connection_lost(), "{err:?}");
    assert!(!session.lost);

    app.managesieve_noop(&mut session, None).unwrap();
    app.modules.net.done();
}

/// A BYE closes the session: the commands after it are refused
/// unwritten, where they failed on the end of the stream.
#[test]
fn a_bye_fails_every_later_command() {
    let (mut app, mut session) = open([Write(b"NOOP\r\n"), Read(b"BYE \"shutting down\"\r\n")]);

    let err = app.managesieve_noop(&mut session, None).unwrap_err();
    assert!(
        matches!(
            &err,
            ManagesieveClientError::Command(ManagesieveCommandError {
                command: "NOOP",
                failure: ManagesieveCommandFailure::Rejected(completion),
            }) if completion.status == ManagesieveStatus::Bye
        ),
        "{err:?}"
    );
    assert!(err.is_connection_lost(), "{err:?}");

    let listed = app.managesieve_script_list(&mut session);
    assert!(
        matches!(listed, Err(ManagesieveClientError::ConnectionLost)),
        "{listed:?}"
    );
    app.modules.net.done();
}

/// A BYE closes the session whichever command it answers, the greeting
/// and the capabilities AUTHENTICATE reads back included.
#[test]
fn a_bye_loses_the_connection_whichever_command_it_answers() {
    const BYE: Step<'static> = Read(b"BYE \"shutting down\"\r\n");

    let (mut app, _) = open([
        BYE,
        Write(b"CAPABILITY\r\n"),
        BYE,
        Write(b"STARTTLS\r\n"),
        BYE,
        Write(AUTH_PLAIN),
        BYE,
        Write(AUTH_PLAIN),
        Read(b"OK\r\n"),
        Write(b"CAPABILITY\r\n"),
        BYE,
        Write(b"LOGOUT\r\n"),
        BYE,
        Write(b"NOOP\r\n"),
        BYE,
        Write(b"UNAUTHENTICATE\r\n"),
        BYE,
        Write(b"HAVESPACE \"main\" 1\r\n"),
        BYE,
        Write(b"LISTSCRIPTS\r\n"),
        BYE,
        Write(b"GETSCRIPT \"main\"\r\n"),
        BYE,
        Write(b"PUTSCRIPT \"main\" {1+}\r\n#\r\n"),
        BYE,
        Write(b"CHECKSCRIPT {1+}\r\n#\r\n"),
        BYE,
        Write(b"SETACTIVE \"main\"\r\n"),
        BYE,
        Write(b"DELETESCRIPT \"main\"\r\n"),
        BYE,
        Write(b"RENAMESCRIPT \"main\" \"old\"\r\n"),
        BYE,
    ]);

    let refresh = ManagesieveAuthenticateOptions {
        ensure_capabilities: true,
        ..inline()
    };

    let errs = [
        app.managesieve_greeting_get(&mut fresh()).unwrap_err(),
        app.managesieve_capability_get(&mut fresh()).unwrap_err(),
        app.managesieve_start_tls(&mut fresh()).unwrap_err(),
        app.managesieve_authenticate(&mut fresh(), plain(), inline())
            .unwrap_err(),
        app.managesieve_authenticate(&mut fresh(), plain(), refresh)
            .unwrap_err(),
        app.managesieve_logout(&mut fresh()).unwrap_err(),
        app.managesieve_noop(&mut fresh(), None).unwrap_err(),
        app.managesieve_unauthenticate(&mut fresh()).unwrap_err(),
        app.managesieve_have_space(&mut fresh(), "main", 1)
            .unwrap_err(),
        app.managesieve_script_list(&mut fresh()).unwrap_err(),
        app.managesieve_script_get(&mut fresh(), "main")
            .unwrap_err(),
        app.managesieve_script_put(&mut fresh(), "main", b"#")
            .unwrap_err(),
        app.managesieve_script_check(&mut fresh(), b"#")
            .unwrap_err(),
        app.managesieve_script_activate(&mut fresh(), Some("main"))
            .unwrap_err(),
        app.managesieve_script_delete(&mut fresh(), "main")
            .unwrap_err(),
        app.managesieve_script_rename(&mut fresh(), "main", "old")
            .unwrap_err(),
    ];
    app.modules.net.done();

    for err in errs {
        assert!(err.is_connection_lost(), "{err:?}");
    }
}

/// A BYE closes the session at whichever step of its opening: the
/// greeting, STARTTLS, AUTHENTICATE. The opening closes its stream.
#[test]
fn a_bye_loses_the_connection_at_every_step_of_the_opening() {
    let mut app = blocking::App::new(&());
    app.modules.net.script([
        Connect(tcp()),
        Read(b"BYE \"too many connections\"\r\n"),
        Close(HANDLE),
        Connect(tcp()),
        Read(b"\"STARTTLS\"\r\nOK\r\n"),
        Write(b"STARTTLS\r\n"),
        Read(b"BYE \"shutting down\"\r\n"),
        Close(HANDLE),
        Connect(tcp()),
        Read(b"\"SASL\" \"PLAIN\"\r\nOK\r\n"),
        Write(AUTH_PLAIN),
        Read(b"BYE \"shutting down\"\r\n"),
        Close(HANDLE),
    ]);

    let transport = localhost();
    let starttls = ManagesieveSessionOpenOptions {
        starttls: true,
        ..Default::default()
    };
    let cleartext = ManagesieveSessionOpenOptions {
        allow_cleartext_auth: true,
        ..Default::default()
    };

    let errs = [
        app.managesieve_session_open(&transport, None, Default::default())
            .unwrap_err(),
        app.managesieve_session_open(&transport, None, starttls)
            .unwrap_err(),
        app.managesieve_session_open(&transport, Some(plain()), cleartext)
            .unwrap_err(),
    ];
    app.modules.net.done();

    for err in errs {
        assert!(err.is_connection_lost(), "{err:?}");
    }
}

/// A session refusing to send a password in the clear fails its opening
/// before any byte of it, and closes its stream.
#[test]
fn a_refused_opening_closes_its_stream() {
    let mut app = blocking::App::new(&());
    app.modules.net.script([
        Connect(tcp()),
        Read(b"\"SASL\" \"PLAIN\"\r\nOK\r\n"),
        Close(HANDLE),
    ]);

    let opened = app.managesieve_session_open(&localhost(), Some(plain()), Default::default());

    assert!(
        matches!(
            opened,
            Err(ManagesieveClientError::SessionOpen(
                ManagesieveSessionOpenError::CleartextAuth(SaslMechanism::Plain)
            ))
        ),
        "{opened:?}"
    );
    app.modules.net.done();
}

/// A random module failing fails the SCRAM exchange before AUTHENTICATE
/// is written: the opening fails and closes its stream.
#[cfg(feature = "scram")]
#[test]
fn a_random_module_failing_writes_no_authenticate() {
    use io_sasl::{rfc5801::SaslGs2ChannelBinding, rfc5802::SaslScramCreds};

    let mut app = blocking::App::new(&());
    app.modules.random.unavailable = true;
    app.modules.net.script([
        Connect(tcp()),
        Read(b"\"SASL\" \"SCRAM-SHA-256\"\r\nOK\r\n"),
        Close(HANDLE),
    ]);

    let creds = SaslScramCreds {
        username: String::from("user"),
        password: String::from("pencil").into(),
        nonce: Vec::new(),
        channel_binding: SaslGs2ChannelBinding::Unsupported,
    };

    let sasl = Some(Sasl::ScramSha256(creds));
    let opened = app.managesieve_session_open(&localhost(), sasl, Default::default());
    let err = opened.unwrap_err();

    assert!(
        matches!(
            err,
            ManagesieveClientError::SessionOpen(ManagesieveSessionOpenError::Authenticate(
                ManagesieveAuthenticateError::Random(RandomError::Unavailable)
            ))
        ),
        "{err:?}"
    );
    assert_eq!(
        err.to_string(),
        "ManageSieve AUTHENTICATE failed: client nonce not drawn"
    );
    assert!(!err.is_connection_lost(), "{err:?}");
    app.modules.net.done();
}

/// A NO to AUTHENTICATE is a refusal read whole: the session is not
/// authenticated, the stream is between two responses, and the next
/// command runs.
#[test]
fn a_refused_authentication_keeps_the_connection() {
    let (mut app, mut session) = open([
        Write(AUTH_PLAIN),
        Read(b"NO \"Authentication failed\"\r\n"),
        Write(b"NOOP\r\n"),
        Read(b"OK\r\n"),
    ]);

    let authenticated = app.managesieve_authenticate(&mut session, plain(), inline());
    let err = authenticated.unwrap_err();
    assert!(!err.is_connection_lost(), "{err:?}");

    app.managesieve_noop(&mut session, None).unwrap();
    app.modules.net.done();
}

/// A server signature that does not verify fails an exchange the server
/// accepted: the session is not one the client may use, and the commands
/// after it are refused unwritten.
#[cfg(feature = "scram")]
#[test]
fn a_wrong_server_signature_fails_every_later_command() {
    use base64::{Engine, engine::general_purpose::STANDARD as base64};
    use io_sasl::{rfc5801::SaslGs2ChannelBinding, rfc5802::SaslScramCreds};

    const CLIENT_FIRST: &str = "biwsbj11c2VyLHI9ck9wck5HZndFYmVSV2diTkVrcU8=";
    const SERVER_FIRST: &str = "cj1yT3ByTkdmd0ViZVJXZ2JORWtxTyVodllEcFdVYTJSYVRDQWZ1eEZJbGopaE5sRiRrMCxzPVcyMlphSjBTTlk3c29Fc1VFamI2Z1E9PSxpPTQwOTY=";
    const CLIENT_FINAL: &str = "Yz1iaXdzLHI9ck9wck5HZndFYmVSV2diTkVrcU8laHZZRHBXVWEyUmFUQ0FmdXhGSWxqKWhObEYkazAscD1kSHpiWmFwV0lrNGpVaE4rVXRlOXl0YWc5empmTUhnc3FtbWl6N0FuZFZRPQ==";

    let signature = format!("v={}", base64.encode([0; 32]));
    let ok = format!("OK (SASL \"{}\")\r\n", base64.encode(signature));
    let auth = format!("AUTHENTICATE \"SCRAM-SHA-256\" \"{CLIENT_FIRST}\"\r\n");
    let challenge = format!("\"{SERVER_FIRST}\"\r\n");
    let response = format!("\"{CLIENT_FINAL}\"\r\n");

    let (mut app, mut session) = open([
        Write(auth.leak().as_bytes()),
        Read(challenge.leak().as_bytes()),
        Write(response.leak().as_bytes()),
        Read(ok.leak().as_bytes()),
    ]);

    let creds = SaslScramCreds {
        username: String::from("user"),
        password: String::from("pencil").into(),
        nonce: b"rOprNGfwEbeRWgbNEkqO".to_vec(),
        channel_binding: SaslGs2ChannelBinding::Unsupported,
    };

    let sasl = Sasl::ScramSha256(creds);
    let authenticated = app.managesieve_authenticate(&mut session, sasl, inline());
    let err = authenticated.unwrap_err();
    assert!(err.is_connection_lost(), "{err:?}");

    let again = app.managesieve_noop(&mut session, None);
    assert!(
        matches!(again, Err(ManagesieveClientError::ConnectionLost)),
        "{again:?}"
    );
    assert!(app.modules.random.asked.is_empty());
    app.modules.net.done();
}

/// A final SASL response that is not base64 ends an exchange the server
/// accepted and the client could not check, whatever the mechanism: the
/// connection is lost.
#[test]
fn a_final_answer_not_decoded_loses_the_connection() {
    let (mut app, mut session) = open([Write(AUTH_PLAIN), Read(b"OK (SASL \"not base64!!\")\r\n")]);

    let authenticated = app.managesieve_authenticate(&mut session, plain(), inline());
    let err = authenticated.unwrap_err();
    app.modules.net.done();

    assert!(err.is_connection_lost(), "{err:?}");
    assert!(session.lost);
}

/// A run dropped mid-command, its host giving up, leaves the stream out
/// of step: the next command is refused before the host sees it and loses
/// the session, and the one after it is refused by the session.
#[test]
fn a_run_dropped_mid_command_loses_the_session() {
    let (mut app, mut session) = open([Write(b"NOOP\r\n")]);

    let dropped = panic::catch_unwind(AssertUnwindSafe(|| {
        app.managesieve_noop(&mut session, None)
    }));
    assert!(dropped.is_err());
    assert!(!session.lost);

    let err = app.managesieve_noop(&mut session, None).unwrap_err();
    assert!(err.is_connection_lost(), "{err:?}");
    assert!(session.lost);

    let mut level: Option<&dyn Error> = Some(&err);
    let mut out_of_step = false;

    while let Some(err) = level {
        out_of_step |= err.is::<NetOutOfStep>();
        level = err.source();
    }

    assert!(out_of_step, "{err:?}");

    let again = app.managesieve_noop(&mut session, None);
    assert!(
        matches!(again, Err(ManagesieveClientError::ConnectionLost)),
        "{again:?}"
    );
    app.modules.net.done();
}

/// A session opens and runs its commands on an asynchronous catalogue as
/// on a blocking one, each command a `Send` future.
#[test]
fn the_async_commands_run_and_are_send() {
    fn send<T: Send>(future: T) -> T {
        future
    }

    let mut app = futures::App::new(&());
    app.modules.net.script([
        Connect(tcp()),
        Read(b"OK\r\n"),
        Write(b"LISTSCRIPTS\r\n"),
        Read(b"\"main\" ACTIVE\r\nOK\r\n"),
    ]);

    let transport = localhost();
    let open = app.managesieve_session_open(&transport, None, Default::default());
    let (mut session, _) = block_on(send(open)).unwrap();

    let scripts = block_on(send(app.managesieve_script_list(&mut session))).unwrap();
    assert_eq!(scripts[0].name, "main");
    assert!(scripts[0].active);
    app.modules.net.done();
}

/// A blocking catalogue on a session whose greeting is read, with
/// `steps` to come.
fn open<const N: usize>(steps: [Step<'static>; N]) -> (blocking::App<'static>, ManagesieveSession) {
    let mut app = blocking::App::new(&());
    app.modules.net.script([Connect(tcp()), Read(b"OK\r\n")]);
    app.modules.net.script(steps);

    let opened = app.managesieve_session_open(&localhost(), None, Default::default());
    let (session, _) = opened.unwrap();

    (app, session)
}

/// A session on [`HANDLE`], not lost.
fn fresh() -> ManagesieveSession {
    ManagesieveSession {
        handle: HANDLE,
        lost: false,
    }
}

fn localhost() -> ManagesieveSessionTransport {
    ManagesieveSessionTransport::Tcp {
        host: String::from("localhost"),
        port: 4190,
    }
}

fn tcp() -> NetEndpoint {
    NetEndpoint::Tcp {
        host: String::from("localhost"),
        port: 4190,
    }
}

fn plain() -> Sasl {
    Sasl::Plain(SaslPlainCreds {
        authzid: None,
        authcid: String::from("alice"),
        passwd: String::from("secret").into(),
    })
}

fn inline() -> ManagesieveAuthenticateOptions {
    ManagesieveAuthenticateOptions {
        initial_response: true,
        ..Default::default()
    }
}

fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());

    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }
    }
}
