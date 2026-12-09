//! # Whole exchanges
//!
//! Whole exchanges on a test catalogue, from the session opening on.
//!
//! The unit tests next to each coroutine feed it bytes directly, which
//! proves the state machine and nothing about the layers around it.
//! These run the commands of `ManagesieveRun` instead, so the framing, the
//! command serialisers, the response parser, the session and the catalogue
//! all have to agree before a test passes. The server is scripted rather
//! than conditional: it asserts the exact bytes it expects, so a change to
//! what a command puts on the wire fails here rather than against
//! somebody's mail server.

#![cfg(feature = "client")]

mod scripted;

use io_free::net::connect::NetEndpoint;
use io_managesieve::{
    client::{ManagesieveRun, ManagesieveSession, error::ManagesieveClientError},
    rfc5804::{
        authenticate::ManagesieveAuthenticateOptions,
        capability::ManagesieveCapabilities,
        response::{ManagesieveResponseCode, ManagesieveStatus},
    },
    session::ManagesieveSessionTransport,
};
use io_sasl::{mechanism::Sasl, rfc4616::plain::SaslPlainCreds, rfc4752::gssapi::SaslGssapiCreds};

use crate::scripted::Step;

const GREETING: &[u8] = b"\"IMPLEMENTATION\" \"Fake ManageSieved\"\r\n\
                          \"SASL\" \"PLAIN\"\r\n\
                          \"SIEVE\" \"fileinto vacation\"\r\n\
                          \"VERSION\" \"1.0\"\r\n\
                          OK\r\n";

const SCRIPT: &[u8] = b"require [\"fileinto\"];\n";

const AUTH_PLAIN: &[u8] = b"AUTHENTICATE \"PLAIN\" \"AGFsaWNlAHNlY3JldA==\"\r\n";

mod blocking {
    io_free::app! {
        net: crate::scripted::net;
        random: crate::scripted::random;
    }
}

/// A literal script name keeps whatever bytes it was stored with,
/// newline included, which a quoted name could not carry.
#[test]
fn a_whole_script_lifecycle_runs_over_one_connection() {
    let (mut app, mut session, capabilities) = serve(vec![
        (AUTH_PLAIN.to_vec(), b"OK \"Logged in.\"\r\n".to_vec()),
        (b"HAVESPACE \"main\" 22\r\n".to_vec(), b"OK\r\n".to_vec()),
        (
            [
                b"PUTSCRIPT \"main\" {22+}\r\n".to_vec(),
                SCRIPT.to_vec(),
                b"\r\n".to_vec(),
            ]
            .concat(),
            b"OK (WARNINGS) \"line 1: nothing is filed\"\r\n".to_vec(),
        ),
        (
            b"LISTSCRIPTS\r\n".to_vec(),
            b"\"main\"\r\n{7}\r\nsummer\n ACTIVE\r\nOK\r\n".to_vec(),
        ),
        (
            b"GETSCRIPT \"main\"\r\n".to_vec(),
            [
                b"{22}\r\n".to_vec(),
                SCRIPT.to_vec(),
                b"\r\nOK\r\n".to_vec(),
            ]
            .concat(),
        ),
        (b"SETACTIVE \"main\"\r\n".to_vec(), b"OK\r\n".to_vec()),
        (b"SETACTIVE \"\"\r\n".to_vec(), b"OK\r\n".to_vec()),
        (
            b"RENAMESCRIPT \"main\" \"backup\"\r\n".to_vec(),
            b"OK\r\n".to_vec(),
        ),
        (b"DELETESCRIPT \"backup\"\r\n".to_vec(), b"OK\r\n".to_vec()),
        (
            b"NOOP \"sync-1\"\r\n".to_vec(),
            b"OK (TAG {6}\r\nsync-1) \"Done\"\r\n".to_vec(),
        ),
        (b"LOGOUT\r\n".to_vec(), b"OK\r\n".to_vec()),
    ]);

    assert_eq!(capabilities.implementation().unwrap(), "Fake ManageSieved");
    assert_eq!(capabilities.sasl(), ["PLAIN"]);
    assert_eq!(capabilities.version().unwrap(), "1.0");

    let opts = ManagesieveAuthenticateOptions {
        initial_response: true,
        ..Default::default()
    };

    app.managesieve_authenticate(&mut session, plain(), opts)
        .unwrap();
    app.managesieve_have_space(&mut session, "main", SCRIPT.len() as u32)
        .unwrap();

    let warnings = app
        .managesieve_script_put(&mut session, "main", SCRIPT)
        .unwrap();
    assert_eq!(warnings.unwrap(), "line 1: nothing is filed");

    let scripts = app.managesieve_script_list(&mut session).unwrap();
    assert_eq!(scripts.len(), 2);
    assert_eq!(scripts[0].name, "main");
    assert!(!scripts[0].active);
    assert_eq!(scripts[1].name, "summer\n");
    assert!(scripts[1].active);

    let script = app.managesieve_script_get(&mut session, "main");
    assert_eq!(script.unwrap(), SCRIPT);

    app.managesieve_script_activate(&mut session, Some("main"))
        .unwrap();
    app.managesieve_script_activate(&mut session, None).unwrap();
    app.managesieve_script_rename(&mut session, "main", "backup")
        .unwrap();
    app.managesieve_script_delete(&mut session, "backup")
        .unwrap();

    let tag = app.managesieve_noop(&mut session, Some("sync-1")).unwrap();
    assert_eq!(tag.unwrap(), "sync-1");

    app.managesieve_logout(&mut session).unwrap();

    app.modules.net.done();
}

/// The raw passthrough hands a rejection back rather than raising it,
/// since seeing the reply is what a caller asked for.
#[test]
fn a_rejection_carries_its_response_code_all_the_way_up() {
    let (mut app, mut session, _) = serve(vec![
        (
            b"DELETESCRIPT \"main\"\r\n".to_vec(),
            b"NO (ACTIVE) \"You may not delete an active script\"\r\n".to_vec(),
        ),
        (
            b"CHECKSCRIPT {20+}\r\nInvalidSieveCommand\n\r\n".to_vec(),
            b"NO {20}\r\nline 1: Syntax error\r\n".to_vec(),
        ),
        (
            b"DELETESCRIPT \"main\"\r\n".to_vec(),
            b"NO (ACTIVE) \"nope\"\r\n".to_vec(),
        ),
    ]);

    let err = app
        .managesieve_script_delete(&mut session, "main")
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "ManageSieve DELETESCRIPT failed: NO (ACTIVE) You may not delete an active script"
    );

    let checked = app.managesieve_script_check(&mut session, b"InvalidSieveCommand\n");
    let err = checked.unwrap_err();
    assert!(err.to_string().contains("line 1: Syntax error"));

    let response = app
        .managesieve_raw(&mut session, b"DELETESCRIPT \"main\"")
        .unwrap();
    assert_eq!(response.completion.status, ManagesieveStatus::No);
    assert_eq!(
        response.completion.code,
        Some(ManagesieveResponseCode::Active)
    );

    app.modules.net.done();
}

/// The exchange published in RFC 7677 section 3, base64 as ManageSieve
/// carries it. Reproducing it whole is what proves the framing carries
/// SCRAM rather than merely compiling against it. The server-final rides
/// in the SASL response code, which is the round trip RFC 5804 section
/// 2.1 lets a server save, and which a mutual mechanism still has to be
/// given before the exchange is closed.
#[cfg(feature = "scram")]
#[test]
fn scram_runs_its_whole_exchange_and_verifies_the_server() {
    use io_sasl::{rfc5801::SaslGs2ChannelBinding, rfc5802::SaslScramCreds};

    const CLIENT_FIRST: &str = "biwsbj11c2VyLHI9ck9wck5HZndFYmVSV2diTkVrcU8=";
    const SERVER_FIRST: &str = "cj1yT3ByTkdmd0ViZVJXZ2JORWtxTyVodllEcFdVYTJSYVRDQWZ1eEZJbGopaE5sRiRrMCxzPVcyMlphSjBTTlk3c29Fc1VFamI2Z1E9PSxpPTQwOTY=";
    const CLIENT_FINAL: &str = "Yz1iaXdzLHI9ck9wck5HZndFYmVSV2diTkVrcU8laHZZRHBXVWEyUmFUQ0FmdXhGSWxqKWhObEYkazAscD1kSHpiWmFwV0lrNGpVaE4rVXRlOXl0YWc5empmTUhnc3FtbWl6N0FuZFZRPQ==";
    const SERVER_FINAL: &str = "dj02cnJpVFJCaTIzV3BSUi93dHVwK21NaFVaVW4vZEI1bkxUSlJzamw5NUc0PQ==";

    let (mut app, mut session, _) = serve(vec![
        (
            format!("AUTHENTICATE \"SCRAM-SHA-256\" \"{CLIENT_FIRST}\"\r\n").into_bytes(),
            format!("\"{SERVER_FIRST}\"\r\n").into_bytes(),
        ),
        (
            format!("\"{CLIENT_FINAL}\"\r\n").into_bytes(),
            format!("OK (SASL \"{SERVER_FINAL}\")\r\n").into_bytes(),
        ),
    ]);

    let creds = SaslScramCreds {
        username: String::from("user"),
        password: String::from("pencil").into(),
        nonce: b"rOprNGfwEbeRWgbNEkqO".to_vec(),
        channel_binding: SaslGs2ChannelBinding::Unsupported,
    };

    let opts = ManagesieveAuthenticateOptions {
        initial_response: true,
        ..Default::default()
    };

    let sasl = Sasl::ScramSha256(creds);
    app.managesieve_authenticate(&mut session, sasl, opts)
        .unwrap();

    app.modules.net.done();
}

/// A success reply cannot stand in for a proof the server never gave,
/// which is the whole point of mutual authentication.
#[cfg(feature = "scram")]
#[test]
fn scram_refuses_an_exchange_that_ended_before_it_verified_anything() {
    use std::error::Error;

    use io_sasl::{rfc5801::SaslGs2ChannelBinding, rfc5802::SaslScramCreds};

    const CLIENT_FIRST: &str = "biwsbj11c2VyLHI9ck9wck5HZndFYmVSV2diTkVrcU8=";

    let (mut app, mut session, _) = serve(vec![(
        format!("AUTHENTICATE \"SCRAM-SHA-256\" \"{CLIENT_FIRST}\"\r\n").into_bytes(),
        b"OK \"Logged in.\"\r\n".to_vec(),
    )]);

    let creds = SaslScramCreds {
        username: String::from("user"),
        password: String::from("pencil").into(),
        nonce: b"rOprNGfwEbeRWgbNEkqO".to_vec(),
        channel_binding: SaslGs2ChannelBinding::Unsupported,
    };

    let opts = ManagesieveAuthenticateOptions {
        initial_response: true,
        ..Default::default()
    };

    let sasl = Sasl::ScramSha256(creds);
    let err = app
        .managesieve_authenticate(&mut session, sasl, opts)
        .unwrap_err();

    let mut level: Option<&dyn Error> = Some(&err);
    let mut named = false;

    while let Some(err) = level {
        named |= err.to_string().contains("server signature");
        level = err.source();
    }

    assert!(named, "{err:?}");

    app.modules.net.done();
}

#[test]
fn an_unsupported_mechanism_is_named_rather_than_skipped() {
    let (mut app, mut session, _) = serve(Vec::new());

    let creds = SaslGssapiCreds {
        token: b"token".to_vec(),
    };

    let err = app
        .managesieve_authenticate(&mut session, creds.into(), Default::default())
        .unwrap_err();

    let ManagesieveClientError::Authenticate(err) = err else {
        panic!("expected an authenticate error, got {err:?}");
    };

    assert_eq!(
        err.to_string(),
        "ManageSieve AUTHENTICATE failed: GSSAPI mechanism is not supported by this crate"
    );

    app.modules.net.done();
}

#[cfg(feature = "url")]
mod from_url {
    use io_managesieve::{
        client::{ManagesieveRun, error::ManagesieveClientError},
        session::{
            ManagesieveSessionOpenError, ManagesieveSessionOpenOptions, ManagesieveSessionTransport,
        },
    };
    use io_sasl::mechanism::SaslMechanism;
    use url::Url;

    use crate::{
        AUTH_PLAIN, GREETING, blocking, plain,
        scripted::{HANDLE, Step::*},
        tcp,
    };

    #[test]
    fn a_cleartext_session_opens_end_to_end_when_the_caller_allows_it() {
        let mut app = blocking::App::new(&());
        app.modules.net.script([
            Connect(tcp()),
            Read(GREETING),
            Write(AUTH_PLAIN),
            Read(b"OK \"Logged in.\"\r\n"),
            Write(b"CAPABILITY\r\n"),
            Read(b"\"OWNER\" \"alice@example.org\"\r\n\"SIEVE\" \"fileinto\"\r\nOK\r\n"),
        ]);

        let url = Url::parse("sieve://localhost").unwrap();
        let transport = ManagesieveSessionTransport::from_url(&url).unwrap();

        let opts = ManagesieveSessionOpenOptions {
            allow_cleartext_auth: true,
            ..Default::default()
        };

        let opened = app.managesieve_session_open(&transport, Some(plain()), opts);
        let (_, data) = opened.unwrap();

        assert_eq!(data.capabilities.owner().unwrap(), "alice@example.org");
        app.modules.net.done();
    }

    #[test]
    fn a_cleartext_session_refuses_to_send_the_password_by_default() {
        let mut app = blocking::App::new(&());
        app.modules
            .net
            .script([Connect(tcp()), Read(GREETING), Close(HANDLE)]);

        let url = Url::parse("sieve://localhost").unwrap();
        let transport = ManagesieveSessionTransport::from_url(&url).unwrap();
        let opened = app.managesieve_session_open(&transport, Some(plain()), Default::default());

        assert!(matches!(
            opened,
            Err(ManagesieveClientError::SessionOpen(
                ManagesieveSessionOpenError::CleartextAuth(SaslMechanism::Plain)
            ))
        ));
        app.modules.net.done();
    }
}

fn plain() -> Sasl {
    SaslPlainCreds {
        authzid: None,
        authcid: String::from("alice"),
        passwd: String::from("secret").into(),
    }
    .into()
}

fn tcp() -> NetEndpoint {
    NetEndpoint::Tcp {
        host: String::from("localhost"),
        port: 4190,
    }
}

/// A blocking catalogue on a session opened over a cleartext connection,
/// the greeting read, with the capabilities it advertised; `script` is the
/// exact bytes each command is expected to write, and the reply it reads.
fn serve(
    script: Vec<(Vec<u8>, Vec<u8>)>,
) -> (
    blocking::App<'static>,
    ManagesieveSession,
    ManagesieveCapabilities,
) {
    let mut app = blocking::App::new(&());
    app.modules
        .net
        .script([Step::Connect(tcp()), Step::Read(GREETING)]);

    for (expected, reply) in script {
        let expected = Step::Write(expected.leak());
        let reply = Step::Read(reply.leak());
        app.modules.net.script([expected, reply]);
    }

    let transport = ManagesieveSessionTransport::Tcp {
        host: String::from("localhost"),
        port: 4190,
    };

    let opened = app.managesieve_session_open(&transport, None, Default::default());
    let (session, data) = opened.unwrap();

    (app, session, data.capabilities)
}
