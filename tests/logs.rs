//! # Logs
//!
//! Offline log test: a capturing logger records every line the commands
//! log at trace level while they send a script and a password, each
//! coroutine driven by hand. It is alone in its binary so that the global
//! logger sees no other test.

#![cfg(feature = "client")]

mod scripted;

use std::sync::Mutex;

use base64::{Engine, engine::general_purpose::STANDARD};
use io_free::io::Io;
use io_managesieve::{
    coroutine::Managesieve,
    rfc5804::{
        authenticate::{ManagesieveAuthenticateOptions, managesieve_authenticate},
        checkscript::managesieve_script_check,
        putscript::managesieve_script_put,
    },
};
use io_sasl::rfc4616::plain::SaslPlainCreds;
use log::{LevelFilter, Log, Metadata, Record, set_logger, set_max_level};

use crate::scripted::{HANDLE, Scripted, Step::*};

/// The private content the script carries, never to be logged.
const PRIVATE: &str = "PRIVATE-CONTENT-7f3a";

/// The password, never to be logged, nor the payload carrying it.
const PASSWORD: &str = "SECRET-PASSWORD-91c2";

const IO: Io<Managesieve> = Io::new();

static LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());

static LOGGER: Capturing = Capturing;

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
    set_logger(&LOGGER).unwrap();
    set_max_level(LevelFilter::Trace);

    let script = format!("# {PRIVATE}\nkeep;\n");
    let payload = STANDARD.encode(format!("\0alice\0{PASSWORD}"));
    let len = script.len();

    let auth = format!("AUTHENTICATE \"PLAIN\" \"{payload}\"\r\n");
    let put = format!("PUTSCRIPT \"main\" {{{len}+}}\r\n{script}\r\n");
    let check = format!("CHECKSCRIPT {{{len}+}}\r\n{script}\r\n");

    let mut stream = Scripted::new(&[
        Write(auth.as_bytes()),
        Read(b"OK\r\n"),
        Write(put.as_bytes()),
        Read(b"OK\r\n"),
        Write(check.as_bytes()),
        Read(b"OK\r\n"),
    ]);

    let creds = SaslPlainCreds {
        authzid: None,
        authcid: String::from("alice"),
        passwd: String::from(PASSWORD).into(),
    };
    let opts = ManagesieveAuthenticateOptions {
        initial_response: true,
        ..Default::default()
    };

    stream
        .pump(managesieve_authenticate(IO, HANDLE, creds, opts))
        .unwrap();
    stream
        .pump(managesieve_script_put(
            IO,
            HANDLE,
            "main",
            script.as_bytes(),
        ))
        .unwrap();
    stream
        .pump(managesieve_script_check(IO, HANDLE, script.as_bytes()))
        .unwrap();
    stream.finish();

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
