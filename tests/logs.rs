//! # Logs
//!
//! Offline log test: a capturing logger records every line the commands
//! log at trace level while they send a script and a password. It is
//! alone in its binary so that the global logger sees no other test.

#![cfg(feature = "client")]

mod scripted;

use std::sync::Mutex;

use base64::{Engine, engine::general_purpose::STANDARD};
use io_free::net::connect::NetEndpoint;
use io_managesieve::{
    client::ManagesieveRun, rfc5804::authenticate::ManagesieveAuthenticateOptions,
    session::ManagesieveSessionTransport,
};
use io_sasl::rfc4616::plain::SaslPlainCreds;
use log::{LevelFilter, Log, Metadata, Record};

use crate::scripted::Step::*;

/// The private content the script carries, never to be logged.
const PRIVATE: &str = "PRIVATE-CONTENT-7f3a";

/// The password, never to be logged, nor the payload carrying it.
const PASSWORD: &str = "SECRET-PASSWORD-91c2";

static LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());

static LOGGER: Capturing = Capturing;

io_free::app! {
    net: crate::scripted::net;
    random: crate::scripted::random;
}

/// A logger keeping every line it is given.
struct Capturing;

impl Log for Capturing {
    fn enabled(&self, _: &Metadata) -> bool {
        true
    }

    fn log(&self, record: &Record) {
        LINES.lock().unwrap().push(record.args().to_string());
    }

    fn flush(&self) {}
}

#[test]
fn neither_a_script_nor_a_password_is_logged() {
    log::set_logger(&LOGGER).unwrap();
    log::set_max_level(LevelFilter::Trace);

    let script = format!("# {PRIVATE}\nkeep;\n");
    let payload = STANDARD.encode(format!("\0alice\0{PASSWORD}"));
    let len = script.len();

    let auth = format!("AUTHENTICATE \"PLAIN\" \"{payload}\"\r\n");
    let put = format!("PUTSCRIPT \"main\" {{{len}+}}\r\n{script}\r\n");
    let check = format!("CHECKSCRIPT {{{len}+}}\r\n{script}\r\n");

    let mut app = App::new(&());
    app.modules.net.script([
        Connect(NetEndpoint::Tcp {
            host: String::from("localhost"),
            port: 4190,
        }),
        Read(b"\"SASL\" \"PLAIN\"\r\nOK\r\n"),
        Write(auth.leak().as_bytes()),
        Read(b"OK\r\n"),
        Write(put.leak().as_bytes()),
        Read(b"OK\r\n"),
        Write(check.leak().as_bytes()),
        Read(b"OK\r\n"),
    ]);

    let transport = ManagesieveSessionTransport::Tcp {
        host: String::from("localhost"),
        port: 4190,
    };

    let opened = app.managesieve_session_open(&transport, None, Default::default());
    let (mut session, _) = opened.unwrap();

    let creds = SaslPlainCreds {
        authzid: None,
        authcid: String::from("alice"),
        passwd: String::from(PASSWORD).into(),
    };
    let opts = ManagesieveAuthenticateOptions {
        initial_response: true,
        ..Default::default()
    };

    app.managesieve_authenticate(&mut session, creds.into(), opts)
        .unwrap();
    app.managesieve_script_put(&mut session, "main", script.as_bytes())
        .unwrap();
    app.managesieve_script_check(&mut session, script.as_bytes())
        .unwrap();
    app.modules.net.done();

    let lines = LINES.lock().unwrap();

    assert!(
        lines.iter().any(|line| line.contains("PUTSCRIPT")),
        "the command line is traced: {lines:?}"
    );

    for line in lines.iter() {
        assert!(!line.contains(PRIVATE), "script logged: {line}");
        assert!(!line.contains(PASSWORD), "password logged: {line}");
        assert!(!line.contains(&payload), "password logged: {line}");
    }
}
