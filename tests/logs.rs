//! # Logs
//!
//! Offline log test: a capturing logger records every line the client
//! logs at trace level while it sends a script and a password. It is
//! alone in its binary so that the global logger sees no other test.

#![cfg(feature = "std")]

use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::Mutex,
    thread,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use io_managesieve::{
    client::{
        ManagesieveClient, connect::ManagesieveClientConnectOptions, std::ManagesieveClientStd,
    },
    rfc5804::authenticate::ManagesieveAuthenticateOptions,
};
use io_sasl::rfc4616::plain::SaslPlainCreds;
use log::{LevelFilter, Log, Metadata, Record};
use pimalaya_stream::proxy::Proxy;
use url::Url;

/// The private content the script carries, never to be logged.
const PRIVATE: &str = "PRIVATE-CONTENT-7f3a";

/// The password, never to be logged, nor the payload carrying it.
const PASSWORD: &str = "SECRET-PASSWORD-91c2";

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
    log::set_logger(&LOGGER).unwrap();
    log::set_max_level(LevelFilter::Trace);

    let script = format!("# {PRIVATE}\nkeep;\n");
    let payload = STANDARD.encode(format!("\0alice\0{PASSWORD}"));
    let len = script.len();
    let exchanges = [
        format!("AUTHENTICATE \"PLAIN\" \"{payload}\"\r\n"),
        format!("PUTSCRIPT \"main\" {{{len}+}}\r\n{script}\r\n"),
        format!("CHECKSCRIPT {{{len}+}}\r\n{script}\r\n"),
    ];

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.write_all(b"\"SASL\" \"PLAIN\"\r\nOK\r\n").unwrap();

        for expected in exchanges {
            let mut request = vec![0; expected.len()];
            stream.read_exact(&mut request).unwrap();
            assert_eq!(String::from_utf8_lossy(&request), expected);
            stream.write_all(b"OK\r\n").unwrap();
        }
    });

    let url = Url::parse(&format!("sieve://{address}")).unwrap();
    let opts = ManagesieveClientConnectOptions {
        proxy: Proxy::None,
        ..Default::default()
    };
    let (mut client, _) = ManagesieveClientStd::connect(&url, opts).unwrap();

    let creds = SaslPlainCreds {
        authzid: None,
        authcid: String::from("alice"),
        passwd: String::from(PASSWORD).into(),
    };
    let opts = ManagesieveAuthenticateOptions {
        initial_response: true,
        ..Default::default()
    };

    client.authenticate(creds.into(), opts).unwrap();
    client.script_put("main", script.as_bytes()).unwrap();
    client.script_check(script.as_bytes()).unwrap();

    drop(client);
    server.join().unwrap();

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
