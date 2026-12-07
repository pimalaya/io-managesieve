//! # Clients
//!
//! The client traits on the scripted host and the std client against a
//! server on a local socket: the read deadlines, the profile check, which
//! failures lose the connection and how a lost one refuses the next
//! command, the error chain of a failed command, STARTTLS by hand.

#![cfg(feature = "std")]

mod scripted;

use core::{error::Error, time::Duration};

use std::{
    io::{ErrorKind, Read, Write},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    thread,
    time::Instant,
};

use io_free::net::{NetError, NetProfile};
use io_managesieve::{
    client::{
        HANDLE, IO, ManagesieveClient, ManagesieveClientAsync,
        connect::ManagesieveClientConnectOptions, error::ManagesieveClientError,
        std::ManagesieveClientStd,
    },
    rfc5804::{
        authenticate::{ManagesieveAuthenticateError, ManagesieveAuthenticateOptions},
        getscript::ManagesieveScriptGetError,
        greeting::ManagesieveGreetingGetError,
        raw::ManagesieveRawError,
        response::{ManagesieveCompletion, ManagesieveResponseParseError, ManagesieveStatus},
        starttls::ManagesieveStartTlsError,
    },
    send::{ManagesieveCommandError, ManagesieveCommandFailure, ManagesieveCommandSendError},
    session::{
        ManagesieveSessionOpenError, ManagesieveSessionOpenOptions, ManagesieveSessionTransport,
        default_alpn, default_port, managesieve_session_start,
    },
};
use io_sasl::{
    mechanism::{Sasl, SaslMechanism},
    rfc4616::plain::{SaslPlainCreds, SaslPlainError},
};
use pimalaya_stream::proxy::Proxy;
use url::Url;

use crate::scripted::{Scripted, Step, Step::*};

const AUTH_PLAIN: &[u8] = b"AUTHENTICATE \"PLAIN\" \"AGFsaWNlAHNlY3JldA==\"\r\n";

/// A server going silent mid-command fails the command once the read
/// deadline passed, rather than blocking for ever.
#[test]
fn a_silent_server_fails_the_command_at_its_read_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.write_all(b"\"VERSION\" \"1.0\"\r\nOK\r\n").unwrap();
        let mut noop = [0; 6];
        stream.read_exact(&mut noop).unwrap();
        thread::sleep(Duration::from_secs(2));
    });

    let url = Url::parse(&format!("sieve://127.0.0.1:{port}")).unwrap();
    let opts = ManagesieveClientConnectOptions {
        proxy: Proxy::None,
        read_timeout: Some(Duration::from_millis(200)),
        ..Default::default()
    };
    let (mut client, _) = ManagesieveClientStd::connect(&url, opts).unwrap();

    let start = Instant::now();
    let err = client.noop(None).unwrap_err();

    assert!(start.elapsed() < Duration::from_secs(1), "{err:?}");
    assert!(
        matches!(
            err,
            ManagesieveClientError::Command(ManagesieveCommandError {
                command: "NOOP",
                failure: ManagesieveCommandFailure::Send(ManagesieveCommandSendError::Net(
                    NetError::TimedOut
                )),
            })
        ),
        "{err:?}"
    );
    server.join().unwrap();
}

/// A server accepting the connection and never answering the
/// ClientHello fails an implicit TLS connect once the read deadline
/// passed, the handshake bounded as the reads are.
#[test]
fn a_silent_tls_peer_fails_the_connect_at_the_read_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let _server = thread::spawn(move || {
        let (_stream, _) = listener.accept().unwrap();
        thread::sleep(Duration::from_secs(5));
    });

    let (tx, rx) = mpsc::channel();

    thread::spawn(move || {
        let url = Url::parse(&format!("sieves://127.0.0.1:{port}")).unwrap();
        let opts = ManagesieveClientConnectOptions {
            proxy: Proxy::None,
            read_timeout: Some(Duration::from_millis(200)),
            ..Default::default()
        };
        let _ = tx.send(ManagesieveClientStd::connect(&url, opts).map(|_| ()));
    });

    let res = rx.recv_timeout(Duration::from_secs(2));
    let res = res.expect("connect still blocked 2 s after a 200 ms deadline");
    let err = res.unwrap_err();

    assert!(
        matches!(
            err,
            ManagesieveClientError::SessionOpen(ManagesieveSessionOpenError::Net(
                NetError::TimedOut
            ))
        ),
        "{err:?}"
    );
}

/// A server that stops reading fails a large PUTSCRIPT once the read
/// deadline passed, the write bounded as the reads are, and loses the
/// connection.
#[test]
fn a_peer_not_reading_fails_a_write_at_the_read_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let _server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.write_all(b"OK\r\n").unwrap();
        thread::sleep(Duration::from_secs(5));
    });

    let mut client = connect_to(port, Some(Duration::from_millis(200)));
    let (tx, rx) = mpsc::channel();

    thread::spawn(move || {
        let put = client.script_put("big", &vec![b'#'; 64 << 20]);
        let _ = tx.send((put.map(|_| ()), client.noop(None).map(|_| ())));
    });

    let res = rx.recv_timeout(Duration::from_secs(2));
    let (put, next) = res.expect("PUTSCRIPT still writing 2 s after a 200 ms deadline");
    let err = put.unwrap_err();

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
    assert!(
        matches!(next, Err(ManagesieveClientError::ConnectionLost)),
        "{next:?}"
    );
}

/// The std client holds the settings of network profile 0 only: session
/// options naming another fail the connect before any socket opens.
#[test]
fn a_profile_other_than_the_default_fails_the_connect_unopened() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();

    let url = Url::parse(&format!("sieve://127.0.0.1:{port}")).unwrap();
    let opts = ManagesieveClientConnectOptions {
        proxy: Proxy::None,
        session: ManagesieveSessionOpenOptions {
            profile: NetProfile(3),
            ..Default::default()
        },
        read_timeout: Some(Duration::from_millis(200)),
        ..Default::default()
    };
    let err = ManagesieveClientStd::connect(&url, opts).unwrap_err();

    assert!(
        matches!(
            err,
            ManagesieveClientError::ProfileUnsupported(NetProfile(3))
        ),
        "{err:?}"
    );
    assert_eq!(
        err.to_string(),
        "ManageSieve network profile 3 unsupported: the std client connects with profile 0 only"
    );
    assert!(!err.is_connection_lost());

    let accepted = listener.accept().map(|_| ());
    assert!(
        matches!(&accepted, Err(err) if err.kind() == ErrorKind::WouldBlock),
        "{accepted:?}"
    );
}

/// The vocabulary embeds io-free's whole network group, so the host
/// answers a close as it answers the commands, and the stream is gone
/// for the next one.
#[test]
fn a_connected_client_closes_its_stream_through_run() {
    let (port, server) = serve(|stream| {
        stream.write_all(b"OK\r\n").unwrap();
    });

    let mut client = connect_to(port, None);
    let handle = client.handle();

    client
        .run(async move {
            let close = IO.close(handle).await;
            close.map_err(ManagesieveSessionOpenError::from)
        })
        .unwrap();
    server.join().unwrap();

    let err = client.noop(None).unwrap_err();
    assert!(err.is_connection_lost(), "{err:?}");
}

/// A command failing at its read deadline leaves its response on the
/// wire, which would answer the next command: that one is refused
/// unwritten.
#[test]
fn a_timed_out_response_answers_no_later_command() {
    let (port, server) = serve(|stream| {
        stream.write_all(b"OK\r\n").unwrap();
        let mut list = [0; 13];
        stream.read_exact(&mut list).unwrap();
        assert_eq!(&list, b"LISTSCRIPTS\r\n");
        thread::sleep(Duration::from_millis(300));
        let _ = stream.write_all(b"\"main\" ACTIVE\r\nOK\r\n");
    });

    let mut client = connect_to(port, Some(Duration::from_millis(200)));
    let err = client.script_list().unwrap_err();
    assert!(format!("{err:?}").contains("TimedOut"), "{err:?}");
    assert!(err.is_connection_lost(), "{err:?}");

    let deleted = client.script_delete("x");
    drop(client);
    server.join().unwrap();

    assert!(
        matches!(deleted, Err(ManagesieveClientError::ConnectionLost)),
        "{deleted:?}"
    );
}

/// A line that does not lex stays in the buffer, and would fail every
/// later command after writing it: those are refused unwritten.
#[test]
fn a_malformed_line_fails_no_later_command() {
    let (port, server) = serve(|stream| {
        stream.write_all(b"OK\r\n").unwrap();
        let mut noop = [0; 6];
        stream.read_exact(&mut noop).unwrap();
        stream.write_all(b"OK \"unterminated\r\n").unwrap();
    });

    let mut client = connect_to(port, None);
    let err = client.noop(None).unwrap_err();
    assert!(err.is_connection_lost(), "{err:?}");

    let again = client.noop(None);
    drop(client);
    server.join().unwrap();

    assert!(
        matches!(again, Err(ManagesieveClientError::ConnectionLost)),
        "{again:?}"
    );
}

/// A cancellation whose reply was not read whole leaves the stream
/// inside it: the commands after it are refused unwritten.
#[test]
fn an_unread_cancellation_reply_fails_every_later_command() {
    let (port, server) = serve(|stream| {
        stream.write_all(b"\"SASL\" \"PLAIN\"\r\nOK\r\n").unwrap();
        let mut auth = [0; 45];
        stream.read_exact(&mut auth).unwrap();
        assert_eq!(
            &auth[..],
            b"AUTHENTICATE \"PLAIN\" \"AGFsaWNlAHNlY3JldA==\"\r\n"
        );
        stream.write_all(b"\"\"\r\n").unwrap();
        let mut cancel = [0; 5];
        stream.read_exact(&mut cancel).unwrap();
        assert_eq!(&cancel, b"\"*\"\r\n");
        stream.write_all(b"NO \"abort").unwrap();
        thread::sleep(Duration::from_millis(300));
        let _ = stream.write_all(b"ed\"\r\n");
    });

    let mut client = connect_to(port, Some(Duration::from_millis(200)));
    let creds = SaslPlainCreds {
        authzid: None,
        authcid: String::from("alice"),
        passwd: String::from("secret").into(),
    };
    let opts = ManagesieveAuthenticateOptions {
        initial_response: true,
        ..Default::default()
    };
    let err = client.authenticate(creds.into(), opts).unwrap_err();
    assert!(err.is_connection_lost(), "{err:?}");

    let again = client.noop(None);
    drop(client);
    server.join().unwrap();

    assert!(
        matches!(again, Err(ManagesieveClientError::ConnectionLost)),
        "{again:?}"
    );
}

/// A NO read whole, even one ending an AUTHENTICATE cancelled
/// properly, leaves the stream between two responses: the next command
/// runs.
#[test]
fn a_refusal_read_whole_keeps_the_connection() {
    let (port, server) = serve(|stream| {
        stream.write_all(b"OK\r\n").unwrap();
        let mut delete = [0; 18];
        stream.read_exact(&mut delete).unwrap();
        assert_eq!(&delete, b"DELETESCRIPT \"x\"\r\n");
        stream
            .write_all(b"NO (NONEXISTENT) \"no such script\"\r\n")
            .unwrap();
        let mut noop = [0; 6];
        stream.read_exact(&mut noop).unwrap();
        stream.write_all(b"OK\r\n").unwrap();
    });

    let mut client = connect_to(port, None);
    let err = client.script_delete("x").unwrap_err();
    assert!(!err.is_connection_lost(), "{err:?}");

    client.noop(None).unwrap();
    drop(client);
    server.join().unwrap();
}

/// A BYE closes the session: the commands after it are refused
/// unwritten, where they failed on the end of the stream.
#[test]
fn a_bye_fails_every_later_command() {
    let (port, server) = serve(|stream| {
        stream.write_all(b"OK\r\n").unwrap();
        let mut noop = [0; 6];
        stream.read_exact(&mut noop).unwrap();
        assert_eq!(&noop, b"NOOP\r\n");
        stream.write_all(b"BYE \"shutting down\"\r\n").unwrap();
    });

    let mut client = connect_to(port, None);
    let err = client.noop(None).unwrap_err();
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

    let listed = client.script_list();
    drop(client);
    server.join().unwrap();

    assert!(
        matches!(listed, Err(ManagesieveClientError::ConnectionLost)),
        "{listed:?}"
    );
}

/// A BYE closes the session whichever command it answers, the
/// greeting and the capabilities AUTHENTICATE reads back included.
#[test]
fn a_bye_loses_the_connection_whichever_command_it_answers() {
    const BYE: Step<'static> = Read(b"BYE \"shutting down\"\r\n");

    let steps = [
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
    ];
    let mut client = Scripted::new(&steps);

    let refresh = ManagesieveAuthenticateOptions {
        ensure_capabilities: true,
        ..inline()
    };

    let errs = [
        client.greeting().unwrap_err(),
        client.capability().unwrap_err(),
        client.starttls().unwrap_err(),
        client.authenticate(plain(), inline()).unwrap_err(),
        client.authenticate(plain(), refresh).unwrap_err(),
        client.logout().unwrap_err(),
        client.noop(None).unwrap_err(),
        client.unauthenticate().unwrap_err(),
        client.have_space("main", 1).unwrap_err(),
        client.script_list().unwrap_err(),
        client.script_get("main").unwrap_err(),
        client.script_put("main", b"#").unwrap_err(),
        client.script_check(b"#").unwrap_err(),
        client.script_activate(Some("main")).unwrap_err(),
        client.script_delete("main").unwrap_err(),
        client.script_rename("main", "old").unwrap_err(),
    ];
    client.finish();

    for err in errs {
        assert!(err.is_connection_lost(), "{err:?}");
    }
}

/// A BYE closes the session at whichever step of its opening: the
/// greeting, STARTTLS, AUTHENTICATE.
#[test]
fn a_bye_loses_the_connection_at_every_step_of_the_opening() {
    let steps = [
        Read(b"BYE \"too many connections\"\r\n"),
        Read(b"\"STARTTLS\"\r\nOK\r\n"),
        Write(b"STARTTLS\r\n"),
        Read(b"BYE \"shutting down\"\r\n"),
        Read(b"\"SASL\" \"PLAIN\"\r\nOK\r\n"),
        Write(AUTH_PLAIN),
        Read(b"BYE \"shutting down\"\r\n"),
    ];
    let mut client = Scripted::new(&steps);

    let transport = ManagesieveSessionTransport::Tcp {
        host: String::from("localhost"),
        port: 4190,
    };
    let starttls = ManagesieveSessionOpenOptions {
        starttls: true,
        ..Default::default()
    };
    let cleartext = ManagesieveSessionOpenOptions {
        allow_cleartext_auth: true,
        ..Default::default()
    };
    let mut start = |sasl: Option<Sasl>, opts| {
        let start = managesieve_session_start(IO, HANDLE, &transport, sasl, opts);
        client.run(start).unwrap_err()
    };

    let errs = [
        start(None, Default::default()),
        start(None, starttls),
        start(Some(plain()), cleartext),
    ];
    client.finish();

    for err in errs {
        assert!(err.is_connection_lost(), "{err:?}");
    }
}

/// A NO to AUTHENTICATE is a refusal read whole: the session is not
/// authenticated, the stream is between two responses, and the next
/// command runs.
#[test]
fn a_refused_authentication_keeps_the_connection() {
    let (port, server) = serve(|stream| {
        stream.write_all(b"\"SASL\" \"PLAIN\"\r\nOK\r\n").unwrap();
        let mut auth = [0; 45];
        stream.read_exact(&mut auth).unwrap();
        stream
            .write_all(b"NO \"Authentication failed\"\r\n")
            .unwrap();
        let mut noop = [0; 6];
        stream.read_exact(&mut noop).unwrap();
        assert_eq!(&noop, b"NOOP\r\n");
        stream.write_all(b"OK\r\n").unwrap();
    });

    let mut client = connect_to(port, None);
    let err = client.authenticate(plain(), inline()).unwrap_err();
    assert!(!err.is_connection_lost(), "{err:?}");

    client.noop(None).unwrap();
    drop(client);
    server.join().unwrap();
}

/// A server signature that does not verify fails an exchange the
/// server accepted: the session is not one the client may use, and the
/// commands after it are refused unwritten.
#[cfg(feature = "scram")]
#[test]
fn a_wrong_server_signature_fails_every_later_command() {
    use base64::{Engine, engine::general_purpose::STANDARD as base64};
    use io_sasl::{rfc5801::SaslGs2ChannelBinding, rfc5802::SaslScramCreds};

    const CLIENT_FIRST: &str = "biwsbj11c2VyLHI9ck9wck5HZndFYmVSV2diTkVrcU8=";
    const SERVER_FIRST: &str = "cj1yT3ByTkdmd0ViZVJXZ2JORWtxTyVodllEcFdVYTJSYVRDQWZ1eEZJbGopaE5sRiRrMCxzPVcyMlphSjBTTlk3c29Fc1VFamI2Z1E9PSxpPTQwOTY=";
    const CLIENT_FINAL: &str = "Yz1iaXdzLHI9ck9wck5HZndFYmVSV2diTkVrcU8laHZZRHBXVWEyUmFUQ0FmdXhGSWxqKWhObEYkazAscD1kSHpiWmFwV0lrNGpVaE4rVXRlOXl0YWc5empmTUhnc3FtbWl6N0FuZFZRPQ==";

    let (port, server) = serve(|stream| {
        stream
            .write_all(b"\"SASL\" \"SCRAM-SHA-256\"\r\nOK\r\n")
            .unwrap();

        let command = format!("AUTHENTICATE \"SCRAM-SHA-256\" \"{CLIENT_FIRST}\"\r\n");
        let mut read = vec![0; command.len()];
        stream.read_exact(&mut read).unwrap();
        assert_eq!(read, command.as_bytes());
        let challenge = format!("\"{SERVER_FIRST}\"\r\n");
        stream.write_all(challenge.as_bytes()).unwrap();

        let response = format!("\"{CLIENT_FINAL}\"\r\n");
        let mut read = vec![0; response.len()];
        stream.read_exact(&mut read).unwrap();
        assert_eq!(read, response.as_bytes());

        let signature = format!("v={}", base64.encode([0; 32]));
        let ok = format!("OK (SASL \"{}\")\r\n", base64.encode(signature));
        stream.write_all(ok.as_bytes()).unwrap();
    });

    let creds = SaslScramCreds {
        username: String::from("user"),
        password: String::from("pencil").into(),
        nonce: b"rOprNGfwEbeRWgbNEkqO".to_vec(),
        channel_binding: SaslGs2ChannelBinding::Unsupported,
    };

    let mut client = connect_to(port, None);
    let authenticated = client.authenticate(Sasl::ScramSha256(creds), inline());
    let err = authenticated.unwrap_err();
    assert!(err.is_connection_lost(), "{err:?}");

    let again = client.noop(None);
    drop(client);
    server.join().unwrap();

    assert!(
        matches!(again, Err(ManagesieveClientError::ConnectionLost)),
        "{again:?}"
    );
}

/// A final SASL response that is not base64 ends an exchange the
/// server accepted and the client could not check, whatever the
/// mechanism: the connection is lost.
#[test]
fn a_final_answer_not_decoded_loses_the_connection() {
    let steps = [Write(AUTH_PLAIN), Read(b"OK (SASL \"not base64!!\")\r\n")];
    let mut client = Scripted::new(&steps);

    let err = client.authenticate(plain(), inline()).unwrap_err();
    client.finish();

    assert!(err.is_connection_lost(), "{err:?}");
}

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

    for err in [
        send(ManagesieveCommandSendError::Eof),
        send(ManagesieveCommandSendError::ResponseTooLarge),
        send(ManagesieveCommandSendError::ParseResponse(parse)),
        send(ManagesieveCommandSendError::Net(NetError::TimedOut)),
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
        ManagesieveClientError::Transport(Box::from("socket gone")),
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
        ManagesieveClientError::from(ManagesieveRawError::Send(ManagesieveCommandSendError::Eof)),
    ] {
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
        ManagesieveClientError::from(ManagesieveSessionOpenError::UrlMissingHost(String::from(
            "sieve:",
        ))),
        ManagesieveClientError::AlpnConflict {
            tls: Vec::new(),
            session: Vec::new(),
        },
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
    const COMMANDS: [&str; 13] = [
        "CAPABILITY",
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

    let fail = |answer: Step<'static>| {
        let steps = [
            Write(b"CAPABILITY\r\n"),
            answer.clone(),
            Write(AUTH_PLAIN),
            Read(b"OK\r\n"),
            Write(b"CAPABILITY\r\n"),
            answer.clone(),
            Write(b"LOGOUT\r\n"),
            answer.clone(),
            Write(b"NOOP\r\n"),
            answer.clone(),
            Write(b"UNAUTHENTICATE\r\n"),
            answer.clone(),
            Write(b"HAVESPACE \"main\" 1\r\n"),
            answer.clone(),
            Write(b"LISTSCRIPTS\r\n"),
            answer.clone(),
            Write(b"GETSCRIPT \"main\"\r\n"),
            answer.clone(),
            Write(b"PUTSCRIPT \"main\" {1+}\r\n#\r\n"),
            answer.clone(),
            Write(b"CHECKSCRIPT {1+}\r\n#\r\n"),
            answer.clone(),
            Write(b"SETACTIVE \"main\"\r\n"),
            answer.clone(),
            Write(b"DELETESCRIPT \"main\"\r\n"),
            answer.clone(),
            Write(b"RENAMESCRIPT \"main\" \"old\"\r\n"),
            answer,
        ];
        let mut client = Scripted::new(&steps);

        let refresh = ManagesieveAuthenticateOptions {
            ensure_capabilities: true,
            ..inline()
        };

        let errs = [
            client.capability().unwrap_err(),
            client.authenticate(plain(), refresh).unwrap_err(),
            client.logout().unwrap_err(),
            client.noop(None).unwrap_err(),
            client.unauthenticate().unwrap_err(),
            client.have_space("main", 1).unwrap_err(),
            client.script_list().unwrap_err(),
            client.script_get("main").unwrap_err(),
            client.script_put("main", b"#").unwrap_err(),
            client.script_check(b"#").unwrap_err(),
            client.script_activate(Some("main")).unwrap_err(),
            client.script_delete("main").unwrap_err(),
            client.script_rename("main", "old").unwrap_err(),
        ];
        client.finish();

        errs
    };

    let cases: [(Step<'static>, &[&str], bool); 3] = [
        (
            Read(b"NO (ACTIVE) \"in use\"\r\n"),
            &[": NO (ACTIVE) in use"],
            false,
        ),
        (
            Read(b"BYE \"shutting down\"\r\n"),
            &[": BYE shutting down"],
            true,
        ),
        (
            Fail(NetError::TimedOut),
            &[
                "",
                "ManageSieve command failed",
                "Network request timed out",
            ],
            true,
        ),
    ];

    for (answer, levels, lost) in cases {
        for (err, command) in fail(answer).iter().zip(COMMANDS) {
            let mut expected = vec![format!("ManageSieve {command} failed{}", levels[0])];
            expected.extend(levels[1..].iter().map(ToString::to_string));

            let mut chain = Vec::new();
            let mut level: Option<&dyn Error> = Some(err);

            while let Some(err) = level {
                chain.push(err.to_string());
                level = err.source();
            }

            assert_eq!(chain, expected);
            assert_eq!(err.is_connection_lost(), lost, "{err:?}");
        }
    }
}

/// The path `starttls` documents: STARTTLS, the upgrade run through
/// `run` under the same handle, then the capabilities read again over
/// TLS, as a server sends them, before the next command.
#[test]
fn starttls_upgrades_then_reads_the_capabilities_again() {
    let steps = [
        Write(b"STARTTLS\r\n"),
        Read(b"OK\r\n"),
        TlsUpgrade("localhost", &[]),
        Read(b"\"SASL\" \"PLAIN\"\r\nOK\r\n"),
        Write(b"UNAUTHENTICATE\r\n"),
        Read(b"OK\r\n"),
    ];
    let mut client = Scripted::new(&steps);

    client.starttls().unwrap();

    let handle = client.handle();
    client
        .run(async move {
            let upgrade = IO.tls_upgrade(handle, String::from("localhost"), Vec::new());
            upgrade.await.map_err(ManagesieveSessionOpenError::from)
        })
        .unwrap();

    let capabilities = client.greeting().unwrap();
    assert_eq!(capabilities.sasl(), ["PLAIN"]);
    assert!(!capabilities.starttls());

    client.unauthenticate().unwrap();
    client.finish();

    assert!(default_alpn().is_empty());
    assert_eq!(default_port("sieve"), 4190);
}

/// Every default of the async surface is a `Send` future.
#[test]
fn the_async_commands_are_send() {
    struct Never;

    impl ManagesieveClientAsync for Never {
        async fn run<F, T, E>(&mut self, _: F) -> Result<T, ManagesieveClientError>
        where
            F: Future<Output = Result<T, E>> + Send,
            T: Send,
            E: Send,
            ManagesieveClientError: From<E>,
        {
            unreachable!("never run")
        }
    }

    fn send<T: Send>(_: T) {}

    let mut client = Never;
    send(client.script_list());
    send(client.script_put("main", &[]));
    send(client.authenticate(
        Sasl::Anonymous(io_sasl::rfc4505::anonymous::SaslAnonymousCreds { message: None }),
        Default::default(),
    ));
}

/// Starts a server running `script` on its first connection, then
/// checking the client wrote nothing more before closing.
fn serve(script: impl FnOnce(&mut TcpStream) + Send + 'static) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        script(&mut stream);

        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest);
        assert!(
            rest.is_empty(),
            "written after the connection was lost: {}",
            String::from_utf8_lossy(&rest)
        );
    });

    (port, server)
}

/// Connects to the server on `port`, without authenticating.
fn connect_to(port: u16, read_timeout: Option<Duration>) -> ManagesieveClientStd {
    let url = Url::parse(&format!("sieve://127.0.0.1:{port}")).unwrap();
    let opts = ManagesieveClientConnectOptions {
        proxy: Proxy::None,
        read_timeout,
        ..Default::default()
    };

    ManagesieveClientStd::connect(&url, opts).unwrap().0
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
