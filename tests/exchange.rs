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

use io_managesieve::{
    client::{ManagesieveRun, ManagesieveSession},
    rfc5804::{authenticate::ManagesieveAuthenticateOptions, capability::ManagesieveCapabilities},
    session::ManagesieveSessionTransport,
};
use io_net::connect::NetEndpoint;
use io_sasl::{mechanism::Sasl, rfc4616::plain::SaslPlainCreds};

use crate::scripted::Step;

const GREETING: &[u8] = b"\"IMPLEMENTATION\" \"Fake ManageSieved\"\r\n\
                          \"SASL\" \"PLAIN\"\r\n\
                          \"SIEVE\" \"fileinto vacation\"\r\n\
                          \"VERSION\" \"1.0\"\r\n\
                          OK\r\n";

const SCRIPT: &[u8] = b"require [\"fileinto\"];\n";

const AUTH_PLAIN: &[u8] = b"AUTHENTICATE \"PLAIN\" \"AGFsaWNlAHNlY3JldA==\"\r\n";

mod blocking {
    use io_free::app;

    app! {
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
