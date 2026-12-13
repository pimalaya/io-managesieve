//! # Commands
//!
//! Each command coroutine of [RFC 5804] and the command exchange they share,
//! run on the scripted host: a success, a rejection, an EOF, and whatever
//! that command gets wrong on its own, pinning the exact bytes it writes.
//!
//! [RFC 5804]: https://www.rfc-editor.org/rfc/rfc5804

#![cfg(feature = "client")]

extern crate alloc;

mod scripted;

mod send {
    use core::pin::pin;

    use alloc::{vec, vec::Vec};

    use io_free::{
        buffer::ReadBuffer,
        io::Io,
        pump::{Pump, PumpState},
    };
    use io_managesieve::{
        coroutine::{Managesieve, ManagesieveYield},
        rfc5804::response::{ManagesieveResponseParseError, ManagesieveStatus},
        send::*,
    };
    use io_net::{NetAnswer, NetError, NetReadParams, NetYield};

    use crate::scripted::{HANDLE, Step::*, run, script};

    const IO: Io<Managesieve> = Io::new();

    struct Ping;

    impl From<Ping> for Vec<u8> {
        fn from(_: Ping) -> Vec<u8> {
            b"NOOP\r\n".to_vec()
        }
    }

    #[test]
    fn writes_the_command_then_reads_its_response() {
        let steps = [Write(b"NOOP\r\n"), Read(b"OK \"NOOP completed\"\r\n")];
        let run = run(managesieve_send(IO, HANDLE, Ping), &steps);

        assert_eq!(run.output.unwrap().completion.status, ManagesieveStatus::Ok);
        assert!(run.unread.is_empty());
    }

    #[test]
    fn reads_a_response_arriving_in_pieces_and_keeps_what_follows() {
        let steps = [
            Read(b"\"IMPLEMENTATION\" \"Ex"),
            Read(b"ample1\"\r\nOK\r\nNOOP\r\n"),
        ];
        let run = run(managesieve_response_read(IO, HANDLE), &steps);

        assert_eq!(run.output.unwrap().data.len(), 1);
        assert_eq!(run.unread, b"NOOP\r\n");
    }

    #[test]
    fn eof_returns_eof_error() {
        let err = script(managesieve_response_read(IO, HANDLE), &[Read(b"")]).unwrap_err();
        assert!(matches!(err, ManagesieveCommandSendError::Eof));
    }

    /// A response reaching the bound unended fails at once, without
    /// asking a read a host whose buffer holds that many bytes would
    /// refuse.
    #[test]
    fn a_response_that_never_ends_returns_a_too_large_error() {
        let flood = vec![b'x'; MAX_RESPONSE];
        let err = script(managesieve_response_read(IO, HANDLE), &[Read(&flood)]).unwrap_err();

        assert!(matches!(err, ManagesieveCommandSendError::ResponseTooLarge));
    }

    #[test]
    fn data_lines_that_never_end_return_a_too_large_error() {
        let mut line = b"{1048576}\r\n".to_vec();
        line.resize(line.len() + 1024 * 1024, b'x');
        line.extend_from_slice(b"\r\n");

        let mut steps = vec![Read(&line); 8];
        steps.push(Read(&line[..MAX_RESPONSE - 8 * line.len()]));
        let err = script(managesieve_response_read(IO, HANDLE), &steps).unwrap_err();

        assert!(matches!(err, ManagesieveCommandSendError::ResponseTooLarge));
    }

    #[test]
    fn a_malformed_response_returns_a_parse_error() {
        let err = script(managesieve_response_read(IO, HANDLE), &[Read(b"MAYBE\r\n")]).unwrap_err();

        assert!(matches!(
            err,
            ManagesieveCommandSendError::ParseResponse(
                ManagesieveResponseParseError::UnknownStatus(_)
            )
        ));
    }

    /// Two responses in one read: the second answers the next command.
    #[test]
    fn bytes_past_the_response_are_left_for_the_next_exchange() {
        let steps = [
            Write(b"NOOP\r\n"),
            Read(b"OK \"first\"\r\n\"OWNER\" \"alice\"\r\nOK"),
        ];
        let run = run(managesieve_send(IO, HANDLE, Ping), &steps);

        assert_eq!(run.output.unwrap().completion.text.unwrap(), "first");
        assert_eq!(run.unread, b"\"OWNER\" \"alice\"\r\nOK");
    }

    /// A completion read before its command was written cannot be its
    /// answer: the command reads the one sent after it.
    #[test]
    fn a_stale_completion_ends_no_command() {
        let steps = [
            Write(b"NOOP\r\n"),
            Read(b"OK \"done\"\r\n\"stale\"\r\nNO \"early\"\r\n"),
            Write(b"NOOP\r\n"),
            Read(b"OK \"real\"\r\n"),
        ];
        let sends = async {
            managesieve_send(IO, HANDLE, Ping).await.unwrap();
            managesieve_send(IO, HANDLE, Ping).await
        };
        let response = script(sends, &steps).unwrap();

        assert!(response.data.is_empty());
        assert_eq!(response.completion.text.unwrap(), "real");
    }

    /// A BYE read before a command closed the session: the command takes
    /// it as its completion without being written, so no write failing on
    /// the closed stream hides it.
    #[test]
    fn a_bye_read_before_the_command_ends_it() {
        let steps = [Write(b"NOOP\r\n"), Read(b"OK\r\nBYE \"shutting down\"\r\n")];
        let sends = async {
            managesieve_send(IO, HANDLE, Ping).await.unwrap();
            managesieve_send(IO, HANDLE, Ping).await
        };
        let response = script(sends, &steps).unwrap();

        assert_eq!(response.completion.status, ManagesieveStatus::Bye);
    }

    /// The bound holds whatever the reads: a completion ending past it
    /// fails as one still incomplete at the bound does.
    #[test]
    fn the_response_bound_does_not_depend_on_the_split() {
        let mut line = b"{1048576}\r\n".to_vec();
        line.resize(line.len() + 1024 * 1024, b'x');
        line.extend_from_slice(b"\r\n");

        let mut wire = Vec::new();

        for _ in 0..8 {
            wire.extend_from_slice(&line);
        }

        wire.extend_from_slice(b"OK {1048500}\r\n");
        wire.resize(wire.len() + 1048500, b'y');
        wire.extend_from_slice(b"\r\n");
        assert!(wire.len() > MAX_RESPONSE);

        let whole = drive(&[&wire]);
        let split = drive(&[&wire[..MAX_RESPONSE], &wire[MAX_RESPONSE..]]);

        assert!(
            matches!(whole, Err(ManagesieveCommandSendError::ResponseTooLarge)),
            "one read: {whole:?}"
        );
        assert!(
            matches!(split, Err(ManagesieveCommandSendError::ResponseTooLarge)),
            "two reads: {split:?}"
        );
    }

    #[test]
    fn a_failed_read_returns_the_host_error() {
        let steps = [Write(b"NOOP\r\n"), Fail(NetError::Interrupted)];
        let err = script(managesieve_send(IO, HANDLE, Ping), &steps).unwrap_err();

        assert!(matches!(
            err,
            ManagesieveCommandSendError::Net(NetError::Interrupted)
        ));
    }

    /// Reads one response answering each read with the next of `reads`
    /// whole, in a buffer holding them all.
    fn drive(reads: &[&[u8]]) -> Result<(), ManagesieveCommandSendError> {
        let coroutine = pin!(managesieve_response_read(IO, HANDLE));
        let mut buffer = ReadBuffer::new(32 * 1024 * 1024, 64 * 1024 * 1024);
        let mut pump = Pump::<Managesieve, _, _>::new(coroutine, &mut buffer);
        let mut reads = reads.iter();

        loop {
            match pump.resume() {
                PumpState::Yielded {
                    request: ManagesieveYield::Net(NetYield::Read(NetReadParams { handle, .. })),
                    mut answer,
                } => {
                    let bytes = reads.next().copied().unwrap_or_default();
                    let spare = answer.spare(handle).unwrap();
                    spare[..bytes.len()].copy_from_slice(bytes);
                    answer.filled(handle, bytes.len());
                }
                PumpState::Yielded { .. } => panic!("a reader only reads"),
                PumpState::Complete(output) => break output.map(|_| ()),
            }
        }
    }
}

mod greeting {
    use alloc::string::ToString;

    use io_free::io::Io;
    use io_managesieve::{
        coroutine::Managesieve, rfc5804::greeting::*, send::ManagesieveCommandSendError,
    };

    use crate::scripted::{HANDLE, Step::*, run, script};

    const IO: Io<Managesieve> = Io::new();

    #[test]
    fn success_returns_the_capabilities() {
        let reply = b"\"IMPLEMENTATION\" \"Example1\"\r\n\"STARTTLS\"\r\nOK\r\n";
        let capabilities = script(managesieve_greeting_get(IO, HANDLE), &[Read(reply)]).unwrap();

        assert_eq!(capabilities.implementation().unwrap(), "Example1");
        assert!(capabilities.starttls());
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let reply = b"BYE \"Too many connections\"\r\n";
        let err = script(managesieve_greeting_get(IO, HANDLE), &[Read(reply)]).unwrap_err();

        let ManagesieveGreetingGetError::Rejected(completion) = err else {
            panic!("expected Rejected, got {err:?}");
        };

        assert_eq!(completion.to_string(), "BYE Too many connections");
    }

    /// The injected command rides in the same segment as the greeting,
    /// so the server would replay it once TLS is up: it stays unread.
    #[test]
    fn trailing_bytes_return_injection_error() {
        let run = run(
            managesieve_greeting_get(IO, HANDLE),
            &[Read(b"OK\r\nNOOP\r\n")],
        );

        assert!(matches!(
            run.output,
            Err(ManagesieveGreetingGetError::Injection)
        ));
        assert_eq!(run.unread, b"NOOP\r\n");
    }

    #[test]
    fn eof_returns_eof_error() {
        let err = script(managesieve_greeting_get(IO, HANDLE), &[Read(b"")]).unwrap_err();

        assert!(matches!(
            err,
            ManagesieveGreetingGetError::Send(ManagesieveCommandSendError::Eof)
        ));
    }

    /// A server sending capability lines for ever never completes its
    /// greeting: the reader stops at the bound rather than reading on.
    #[test]
    fn an_endless_greeting_returns_a_too_large_error() {
        let line = b"\"SIEVE\" \"fileinto vacation\"\r\n";
        let steps = [ReadForever(line)];
        let err = script(managesieve_greeting_get(IO, HANDLE), &steps).unwrap_err();

        assert!(matches!(
            err,
            ManagesieveGreetingGetError::Send(ManagesieveCommandSendError::ResponseTooLarge)
        ));
    }
}

mod capability {
    use alloc::{string::ToString, vec};

    use io_free::io::Io;
    use io_managesieve::{
        coroutine::Managesieve,
        rfc5804::{
            capability::*,
            response::{ManagesieveDataLine, ManagesieveResponse, ManagesieveToken},
        },
        send::{ManagesieveCommandFailure, ManagesieveCommandSendError},
    };

    use crate::scripted::{HANDLE, Step::*, script};

    const IO: Io<Managesieve> = Io::new();

    #[test]
    fn reads_every_capability_the_specification_defines() {
        let buf = b"\"IMPlemENTATION\" \"Example1 ManageSieved v001\"\r\n\
                    \"SASl\" \"PLAIN SCRAM-SHA-1\"\r\n\
                    \"SIeVE\" \"fileinto vacation\"\r\n\
                    \"StaRTTLS\"\r\n\
                    \"NOTIFY\" \"xmpp mailto\"\r\n\
                    \"MAXREdIRECTS\" \"5\"\r\n\
                    \"LANGUAGE\" \"ru\"\r\n\
                    \"OWNER\" \"alexey@example.com\"\r\n\
                    \"UNAUTHENTICATE\"\r\n\
                    \"VERSION\" \"1.0\"\r\n\
                    OK\r\n";

        let (response, _) = ManagesieveResponse::parse(buf).unwrap().unwrap();
        let capabilities = ManagesieveCapabilities::parse(&response.data);

        assert_eq!(
            capabilities.implementation().unwrap(),
            "Example1 ManageSieved v001"
        );
        assert_eq!(capabilities.version().unwrap(), "1.0");
        assert_eq!(capabilities.sasl(), vec!["PLAIN", "SCRAM-SHA-1"]);
        assert_eq!(capabilities.sieve(), vec!["fileinto", "vacation"]);
        assert_eq!(capabilities.notify(), vec!["xmpp", "mailto"]);
        assert_eq!(capabilities.max_redirects(), Some(5));
        assert_eq!(capabilities.language().unwrap(), "ru");
        assert_eq!(capabilities.owner().unwrap(), "alexey@example.com");
        assert!(capabilities.starttls());
        assert!(capabilities.unauthenticate());
    }

    #[test]
    fn answers_nothing_for_what_the_server_left_out() {
        let capabilities = ManagesieveCapabilities::default();

        assert!(capabilities.implementation().is_none());
        assert!(capabilities.version().is_none());
        assert!(capabilities.language().is_none());
        assert!(capabilities.owner().is_none());
        assert!(capabilities.max_redirects().is_none());
        assert!(capabilities.sasl().is_empty());
        assert!(capabilities.sieve().is_empty());
        assert!(capabilities.notify().is_empty());
        assert!(!capabilities.starttls());
        assert!(!capabilities.unauthenticate());
        assert!(!capabilities.has("SIEVE"));
    }

    #[test]
    fn skips_a_line_opening_on_something_other_than_a_name() {
        let data = vec![
            ManagesieveDataLine {
                tokens: vec![ManagesieveToken::Atom(String::from("ACTIVE"))],
            },
            ManagesieveDataLine {
                tokens: vec![
                    ManagesieveToken::String(b"SIEVE".to_vec()),
                    ManagesieveToken::String(b"fileinto".to_vec()),
                ],
            },
        ];

        let capabilities = ManagesieveCapabilities::parse(&data);

        assert_eq!(capabilities.to_string(), "SIEVE fileinto");
        assert!(capabilities.max_redirects().is_none());
    }

    #[test]
    fn ignores_a_maxredirects_that_is_not_a_number() {
        let buf = b"\"MAXREDIRECTS\" \"many\"\r\nOK\r\n";
        let (response, _) = ManagesieveResponse::parse(buf).unwrap().unwrap();
        let capabilities = ManagesieveCapabilities::parse(&response.data);

        assert!(capabilities.max_redirects().is_none());
    }

    #[test]
    fn success_returns_the_capabilities() {
        let steps = [
            Write(b"CAPABILITY\r\n"),
            Read(b"\"SIEVE\" \"fileinto\"\r\nOK\r\n"),
        ];
        let capabilities = script(managesieve_capability_get(IO, HANDLE), &steps).unwrap();

        assert_eq!(capabilities.sieve(), vec!["fileinto"]);
    }

    #[test]
    fn rejection_returns_rejected_error() {
        let steps = [Write(b"CAPABILITY\r\n"), Read(b"NO \"not now\"\r\n")];
        let err = script(managesieve_capability_get(IO, HANDLE), &steps).unwrap_err();

        let ManagesieveCommandFailure::Rejected(completion) = &err.failure else {
            panic!("expected Rejected, got {err:?}");
        };
        assert_eq!(completion.to_string(), "NO not now");
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"CAPABILITY\r\n"), Read(b"")];
        let err = script(managesieve_capability_get(IO, HANDLE), &steps).unwrap_err();

        assert!(matches!(
            err.failure,
            ManagesieveCommandFailure::Send(ManagesieveCommandSendError::Eof)
        ));
    }
}

mod starttls {
    use alloc::string::ToString;

    use io_free::io::Io;
    use io_managesieve::{
        coroutine::Managesieve,
        rfc5804::starttls::*,
        send::{ManagesieveCommandSendError, managesieve_response_read},
    };

    use crate::scripted::{HANDLE, Step::*, run, script};

    const IO: Io<Managesieve> = Io::new();

    #[test]
    fn success_returns_ok() {
        let steps = [Write(b"STARTTLS\r\n"), Read(b"OK\r\n")];
        script(managesieve_start_tls(IO, HANDLE), &steps).unwrap();
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let steps = [
            Write(b"STARTTLS\r\n"),
            Read(b"NO \"TLS not available\"\r\n"),
        ];
        let err = script(managesieve_start_tls(IO, HANDLE), &steps).unwrap_err();

        let ManagesieveStartTlsError::Rejected(completion) = err else {
            panic!("expected Rejected, got {err:?}");
        };

        assert_eq!(completion.to_string(), "NO TLS not available");
    }

    /// The injected command rides in the same segment as the OK, so the
    /// server would replay it inside the TLS session: it stays unread.
    #[test]
    fn trailing_bytes_refuse_the_upgrade() {
        let steps = [Write(b"STARTTLS\r\n"), Read(b"OK\r\nNOOP\r\n")];
        let run = run(managesieve_start_tls(IO, HANDLE), &steps);

        assert!(matches!(
            run.output,
            Err(ManagesieveStartTlsError::Injection)
        ));
        assert_eq!(run.unread, b"NOOP\r\n");
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"STARTTLS\r\n"), Read(b"")];
        let err = script(managesieve_start_tls(IO, HANDLE), &steps).unwrap_err();

        assert!(matches!(
            err,
            ManagesieveStartTlsError::Send(ManagesieveCommandSendError::Eof)
        ));
    }

    /// An OK read before the command was written cannot be its answer:
    /// the refusal sent after it is.
    #[test]
    fn an_ok_read_before_its_command_is_not_its_answer() {
        let steps = [
            Read(b"OK\r\nOK \"stale\"\r\n"),
            Write(b"STARTTLS\r\n"),
            Read(b"NO \"TLS not available\"\r\n"),
        ];
        let exchange = async {
            managesieve_response_read(IO, HANDLE).await.unwrap();
            managesieve_start_tls(IO, HANDLE).await
        };
        let err = script(exchange, &steps).unwrap_err();

        assert!(matches!(err, ManagesieveStartTlsError::Rejected(_)));
    }
}

mod logout {
    use alloc::string::ToString;

    use io_free::io::Io;
    use io_managesieve::{
        coroutine::Managesieve,
        rfc5804::logout::*,
        send::{ManagesieveCommandFailure, ManagesieveCommandSendError},
    };

    use crate::scripted::{HANDLE, Step::*, script};

    const IO: Io<Managesieve> = Io::new();

    #[test]
    fn success_returns_ok() {
        let steps = [Write(b"LOGOUT\r\n"), Read(b"OK\r\n")];
        script(managesieve_logout(IO, HANDLE), &steps).unwrap();
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let steps = [Write(b"LOGOUT\r\n"), Read(b"NO \"what\"\r\n")];
        let err = script(managesieve_logout(IO, HANDLE), &steps).unwrap_err();

        let ManagesieveCommandFailure::Rejected(completion) = &err.failure else {
            panic!("expected Rejected, got {err:?}");
        };

        assert_eq!(completion.to_string(), "NO what");
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"LOGOUT\r\n"), Read(b"")];
        let err = script(managesieve_logout(IO, HANDLE), &steps).unwrap_err();

        assert!(matches!(
            err.failure,
            ManagesieveCommandFailure::Send(ManagesieveCommandSendError::Eof)
        ));
    }
}

mod noop {
    use core::error::Error;

    use alloc::{string::ToString, vec::Vec};

    use io_free::io::Io;
    use io_managesieve::{
        coroutine::Managesieve,
        rfc5804::noop::*,
        send::{ManagesieveCommandFailure, ManagesieveCommandSendError},
    };
    use io_net::NetError;

    use crate::scripted::{HANDLE, Step::*, script};

    const IO: Io<Managesieve> = Io::new();

    #[test]
    fn success_returns_no_tag() {
        let steps = [Write(b"NOOP\r\n"), Read(b"OK \"NOOP completed\"\r\n")];
        let tag = script(managesieve_noop(IO, HANDLE, None), &steps).unwrap();

        assert_eq!(tag, None);
    }

    #[test]
    fn a_tagged_noop_returns_the_tag_the_server_echoed() {
        let steps = [
            Write(b"NOOP \"STARTTLS-SYNC-42\"\r\n"),
            Read(b"OK (TAG {16}\r\nSTARTTLS-SYNC-42) \"Done\"\r\n"),
        ];
        let noop = managesieve_noop(IO, HANDLE, Some("STARTTLS-SYNC-42"));
        let tag = script(noop, &steps).unwrap();

        assert_eq!(tag.unwrap(), "STARTTLS-SYNC-42");
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let steps = [Write(b"NOOP\r\n"), Read(b"NO \"Unknown command\"\r\n")];
        let err = script(managesieve_noop(IO, HANDLE, None), &steps).unwrap_err();

        let ManagesieveCommandFailure::Rejected(completion) = &err.failure else {
            panic!("expected Rejected, got {err:?}");
        };

        assert_eq!(completion.to_string(), "NO Unknown command");
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"NOOP\r\n"), Read(b"")];
        let err = script(managesieve_noop(IO, HANDLE, None), &steps).unwrap_err();

        assert!(matches!(
            err.failure,
            ManagesieveCommandFailure::Send(ManagesieveCommandSendError::Eof)
        ));
    }

    /// Each message of the chain says its own level, the wrapped error
    /// being reached through `source` only.
    #[test]
    fn a_failed_read_says_each_level_once() {
        let steps = [Write(b"NOOP\r\n"), Fail(NetError::TimedOut)];
        let err = script(managesieve_noop(IO, HANDLE, None), &steps).unwrap_err();

        let mut chain = Vec::new();
        let mut level: Option<&dyn Error> = Some(&err);

        while let Some(err) = level {
            chain.push(err.to_string());
            level = err.source();
        }

        assert_eq!(
            chain,
            [
                "ManageSieve NOOP failed",
                "ManageSieve command failed",
                "Network request timed out",
            ]
        );
    }
}

mod unauthenticate {
    use alloc::string::ToString;

    use io_free::io::Io;
    use io_managesieve::{
        coroutine::Managesieve,
        rfc5804::unauthenticate::*,
        send::{ManagesieveCommandFailure, ManagesieveCommandSendError},
    };

    use crate::scripted::{HANDLE, Step::*, script};

    const IO: Io<Managesieve> = Io::new();

    #[test]
    fn success_returns_ok() {
        let steps = [Write(b"UNAUTHENTICATE\r\n"), Read(b"OK\r\n")];
        script(managesieve_unauthenticate(IO, HANDLE), &steps).unwrap();
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let steps = [
            Write(b"UNAUTHENTICATE\r\n"),
            Read(b"NO \"Unknown command\"\r\n"),
        ];
        let err = script(managesieve_unauthenticate(IO, HANDLE), &steps).unwrap_err();

        let ManagesieveCommandFailure::Rejected(completion) = &err.failure else {
            panic!("expected Rejected, got {err:?}");
        };

        assert_eq!(completion.to_string(), "NO Unknown command");
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"UNAUTHENTICATE\r\n"), Read(b"")];
        let err = script(managesieve_unauthenticate(IO, HANDLE), &steps).unwrap_err();

        assert!(matches!(
            err.failure,
            ManagesieveCommandFailure::Send(ManagesieveCommandSendError::Eof)
        ));
    }
}

mod havespace {
    use io_free::io::Io;
    use io_managesieve::{
        coroutine::Managesieve,
        rfc5804::{
            havespace::*,
            response::{ManagesieveQuota, ManagesieveResponseCode},
        },
        send::{ManagesieveCommandFailure, ManagesieveCommandSendError},
    };

    use crate::scripted::{HANDLE, Step::*, script};

    const IO: Io<Managesieve> = Io::new();

    #[test]
    fn success_returns_ok() {
        let steps = [Write(b"HAVESPACE \"foobar\" 435\r\n"), Read(b"OK\r\n")];
        script(managesieve_have_space(IO, HANDLE, "foobar", 435), &steps).unwrap();
    }

    #[test]
    fn a_quota_returns_rejected_error_naming_the_limit() {
        let steps = [
            Write(b"HAVESPACE \"myscript\" 999999\r\n"),
            Read(b"NO (QUOTA/MAXSIZE) \"Quota exceeded\"\r\n"),
        ];
        let space = managesieve_have_space(IO, HANDLE, "myscript", 999999);
        let err = script(space, &steps).unwrap_err();

        let ManagesieveCommandFailure::Rejected(completion) = &err.failure else {
            panic!("expected Rejected, got {err:?}");
        };

        assert_eq!(
            completion.code,
            Some(ManagesieveResponseCode::Quota(Some(
                ManagesieveQuota::MaxSize
            )))
        );
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"HAVESPACE \"foobar\" 1\r\n"), Read(b"")];
        let err = script(managesieve_have_space(IO, HANDLE, "foobar", 1), &steps).unwrap_err();

        assert!(matches!(
            err.failure,
            ManagesieveCommandFailure::Send(ManagesieveCommandSendError::Eof)
        ));
    }
}

mod listscripts {
    use alloc::string::ToString;

    use io_free::io::Io;
    use io_managesieve::{
        coroutine::Managesieve,
        rfc5804::listscripts::*,
        send::{ManagesieveCommandFailure, ManagesieveCommandSendError},
    };

    use crate::scripted::{HANDLE, Step::*, script};

    const IO: Io<Managesieve> = Io::new();

    #[test]
    fn success_returns_the_scripts_and_marks_the_active_one() {
        let steps = [
            Write(b"LISTSCRIPTS\r\n"),
            Read(b"\"summer_script\"\r\n{13}\r\nclever\"script\r\n\"main\" active\r\nOK\r\n"),
        ];
        let scripts = script(managesieve_script_list(IO, HANDLE), &steps).unwrap();

        assert_eq!(scripts.len(), 3);
        assert_eq!(scripts[0].to_string(), "summer_script");
        assert_eq!(scripts[1].name, "clever\"script");
        assert!(!scripts[1].active);
        assert_eq!(scripts[2].to_string(), "main (active)");
    }

    #[test]
    fn no_script_returns_an_empty_list() {
        let steps = [Write(b"LISTSCRIPTS\r\n"), Read(b"OK\r\n")];
        let scripts = script(managesieve_script_list(IO, HANDLE), &steps).unwrap();

        assert!(scripts.is_empty());
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let steps = [
            Write(b"LISTSCRIPTS\r\n"),
            Read(b"NO \"Authenticate first\"\r\n"),
        ];
        let err = script(managesieve_script_list(IO, HANDLE), &steps).unwrap_err();

        let ManagesieveCommandFailure::Rejected(completion) = &err.failure else {
            panic!("expected Rejected, got {err:?}");
        };

        assert_eq!(completion.to_string(), "NO Authenticate first");
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"LISTSCRIPTS\r\n"), Read(b"")];
        let err = script(managesieve_script_list(IO, HANDLE), &steps).unwrap_err();

        assert!(matches!(
            err.failure,
            ManagesieveCommandFailure::Send(ManagesieveCommandSendError::Eof)
        ));
    }
}

mod getscript {
    use io_free::io::Io;
    use io_managesieve::{
        coroutine::Managesieve,
        rfc5804::{getscript::*, response::ManagesieveResponseCode},
        send::{ManagesieveCommandError, ManagesieveCommandFailure, ManagesieveCommandSendError},
    };

    use crate::scripted::{HANDLE, Step::*, script};

    const IO: Io<Managesieve> = Io::new();

    #[test]
    fn success_returns_the_script_bytes() {
        let steps = [
            Write(b"GETSCRIPT \"myscript\"\r\n"),
            Read(b"{54}\r\n#this is my wonderful script\r\nreject \"I reject all\";\r\n\r\nOK\r\n"),
        ];
        let script = script(managesieve_script_get(IO, HANDLE, "myscript"), &steps).unwrap();

        assert_eq!(
            script,
            b"#this is my wonderful script\r\nreject \"I reject all\";\r\n"
        );
    }

    #[test]
    fn quotes_a_name_that_needs_a_literal() {
        let steps = [
            Write(b"GETSCRIPT {9+}\r\ntwo\nlines\r\n"),
            Read(b"\"x\"\r\nOK\r\n"),
        ];
        script(managesieve_script_get(IO, HANDLE, "two\nlines"), &steps).unwrap();
    }

    #[test]
    fn missing_script_returns_missing_script_error() {
        let steps = [Write(b"GETSCRIPT \"myscript\"\r\n"), Read(b"OK\r\n")];
        let err = script(managesieve_script_get(IO, HANDLE, "myscript"), &steps).unwrap_err();

        assert!(matches!(err, ManagesieveScriptGetError::MissingScript));
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let steps = [
            Write(b"GETSCRIPT \"baz\"\r\n"),
            Read(b"NO (NONEXISTENT) \"There is no script by that name\"\r\n"),
        ];
        let err = script(managesieve_script_get(IO, HANDLE, "baz"), &steps).unwrap_err();

        let ManagesieveScriptGetError::Command(ManagesieveCommandError {
            failure: ManagesieveCommandFailure::Rejected(completion),
            ..
        }) = &err
        else {
            panic!("expected Rejected, got {err:?}");
        };

        assert_eq!(completion.code, Some(ManagesieveResponseCode::Nonexistent));
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"GETSCRIPT \"myscript\"\r\n"), Read(b"")];
        let err = script(managesieve_script_get(IO, HANDLE, "myscript"), &steps).unwrap_err();

        assert!(matches!(
            err,
            ManagesieveScriptGetError::Command(ManagesieveCommandError {
                failure: ManagesieveCommandFailure::Send(ManagesieveCommandSendError::Eof),
                ..
            })
        ));
    }
}

mod putscript {
    use alloc::string::ToString;

    use io_free::io::Io;
    use io_managesieve::{
        coroutine::Managesieve,
        rfc5804::putscript::*,
        send::{ManagesieveCommandFailure, ManagesieveCommandSendError},
    };

    use crate::scripted::{HANDLE, Step::*, script};

    const IO: Io<Managesieve> = Io::new();

    #[test]
    fn success_returns_no_warning() {
        let steps = [
            Write(b"PUTSCRIPT \"main\" {22+}\r\nrequire [\"fileinto\"];\n\r\n"),
            Read(b"OK\r\n"),
        ];
        let put = managesieve_script_put(IO, HANDLE, "main", b"require [\"fileinto\"];\n");

        assert_eq!(script(put, &steps).unwrap(), None);
    }

    #[test]
    fn success_with_warnings_returns_their_text() {
        let steps = [
            Write(b"PUTSCRIPT \"main\" {16+}\r\nredirect \"a@b\";\n\r\n"),
            Read(b"OK (WARNINGS) \"line 8: redirect limit is 2\"\r\n"),
        ];
        let put = managesieve_script_put(IO, HANDLE, "main", b"redirect \"a@b\";\n");
        let warnings = script(put, &steps).unwrap();

        assert_eq!(warnings.unwrap(), "line 8: redirect limit is 2");
    }

    #[test]
    fn a_syntax_error_returns_rejected_error() {
        let steps = [
            Write(b"PUTSCRIPT \"foo\" {20+}\r\nInvalidSieveCommand\n\r\n"),
            Read(b"NO \"line 2: Syntax error\"\r\n"),
        ];
        let put = managesieve_script_put(IO, HANDLE, "foo", b"InvalidSieveCommand\n");
        let err = script(put, &steps).unwrap_err();

        let ManagesieveCommandFailure::Rejected(completion) = &err.failure else {
            panic!("expected Rejected, got {err:?}");
        };

        assert_eq!(completion.to_string(), "NO line 2: Syntax error");
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"PUTSCRIPT \"main\" {0+}\r\n\r\n"), Read(b"")];
        let err = script(managesieve_script_put(IO, HANDLE, "main", b""), &steps).unwrap_err();

        assert!(matches!(
            err.failure,
            ManagesieveCommandFailure::Send(ManagesieveCommandSendError::Eof)
        ));
    }
}

mod checkscript {
    use alloc::string::ToString;

    use io_free::io::Io;
    use io_managesieve::{
        coroutine::Managesieve,
        rfc5804::checkscript::*,
        send::{ManagesieveCommandFailure, ManagesieveCommandSendError},
    };

    use crate::scripted::{HANDLE, Step::*, script};

    const IO: Io<Managesieve> = Io::new();

    #[test]
    fn success_returns_no_warning() {
        let steps = [
            Write(b"CHECKSCRIPT {9+}\r\n#comment\n\r\n"),
            Read(b"OK\r\n"),
        ];
        let check = managesieve_script_check(IO, HANDLE, b"#comment\n");

        assert_eq!(script(check, &steps).unwrap(), None);
    }

    #[test]
    fn success_with_warnings_returns_their_text() {
        let steps = [
            Write(b"CHECKSCRIPT {9+}\r\n#comment\n\r\n"),
            Read(b"OK (WARNINGS) \"line 1: nothing happens\"\r\n"),
        ];
        let check = managesieve_script_check(IO, HANDLE, b"#comment\n");

        assert_eq!(
            script(check, &steps).unwrap().unwrap(),
            "line 1: nothing happens"
        );
    }

    #[test]
    fn a_syntax_error_returns_rejected_error() {
        let steps = [
            Write(b"CHECKSCRIPT {20+}\r\nInvalidSieveCommand\n\r\n"),
            Read(b"NO \"line 2: Syntax error\"\r\n"),
        ];
        let check = managesieve_script_check(IO, HANDLE, b"InvalidSieveCommand\n");
        let err = script(check, &steps).unwrap_err();

        let ManagesieveCommandFailure::Rejected(completion) = &err.failure else {
            panic!("expected Rejected, got {err:?}");
        };

        assert_eq!(completion.to_string(), "NO line 2: Syntax error");
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"CHECKSCRIPT {0+}\r\n\r\n"), Read(b"")];
        let err = script(managesieve_script_check(IO, HANDLE, b""), &steps).unwrap_err();

        assert!(matches!(
            err.failure,
            ManagesieveCommandFailure::Send(ManagesieveCommandSendError::Eof)
        ));
    }
}

mod setactive {
    use io_free::io::Io;
    use io_managesieve::{
        coroutine::Managesieve,
        rfc5804::{response::ManagesieveResponseCode, setactive::*},
        send::{ManagesieveCommandFailure, ManagesieveCommandSendError},
    };

    use crate::scripted::{HANDLE, Step::*, script};

    const IO: Io<Managesieve> = Io::new();

    #[test]
    fn success_returns_ok() {
        let steps = [Write(b"SETACTIVE \"vacationscript\"\r\n"), Read(b"OK\r\n")];
        let activate = managesieve_script_activate(IO, HANDLE, Some("vacationscript"));
        script(activate, &steps).unwrap();
    }

    #[test]
    fn no_name_deactivates_through_the_empty_name() {
        let steps = [Write(b"SETACTIVE \"\"\r\n"), Read(b"OK\r\n")];
        script(managesieve_script_activate(IO, HANDLE, None), &steps).unwrap();
    }

    #[test]
    fn an_unknown_name_returns_rejected_error() {
        let steps = [
            Write(b"SETACTIVE \"baz\"\r\n"),
            Read(b"NO (NONEXISTENT) \"There is no script by that name\"\r\n"),
        ];
        let err = script(managesieve_script_activate(IO, HANDLE, Some("baz")), &steps).unwrap_err();

        let ManagesieveCommandFailure::Rejected(completion) = &err.failure else {
            panic!("expected Rejected, got {err:?}");
        };

        assert_eq!(completion.code, Some(ManagesieveResponseCode::Nonexistent));
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"SETACTIVE \"main\"\r\n"), Read(b"")];
        let err = script(
            managesieve_script_activate(IO, HANDLE, Some("main")),
            &steps,
        )
        .unwrap_err();

        assert!(matches!(
            err.failure,
            ManagesieveCommandFailure::Send(ManagesieveCommandSendError::Eof)
        ));
    }
}

mod deletescript {
    use io_free::io::Io;
    use io_managesieve::{
        coroutine::Managesieve,
        rfc5804::{deletescript::*, response::ManagesieveResponseCode},
        send::{ManagesieveCommandFailure, ManagesieveCommandSendError},
    };

    use crate::scripted::{HANDLE, Step::*, script};

    const IO: Io<Managesieve> = Io::new();

    #[test]
    fn success_returns_ok() {
        let steps = [Write(b"DELETESCRIPT \"foo\"\r\n"), Read(b"OK\r\n")];
        script(managesieve_script_delete(IO, HANDLE, "foo"), &steps).unwrap();
    }

    #[test]
    fn deleting_the_active_script_returns_rejected_error() {
        let steps = [
            Write(b"DELETESCRIPT \"baz\"\r\n"),
            Read(b"NO (ACTIVE) \"You may not delete an active script\"\r\n"),
        ];
        let err = script(managesieve_script_delete(IO, HANDLE, "baz"), &steps).unwrap_err();

        let ManagesieveCommandFailure::Rejected(completion) = &err.failure else {
            panic!("expected Rejected, got {err:?}");
        };

        assert_eq!(completion.code, Some(ManagesieveResponseCode::Active));
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"DELETESCRIPT \"foo\"\r\n"), Read(b"")];
        let err = script(managesieve_script_delete(IO, HANDLE, "foo"), &steps).unwrap_err();

        assert!(matches!(
            err.failure,
            ManagesieveCommandFailure::Send(ManagesieveCommandSendError::Eof)
        ));
    }
}

mod renamescript {
    use alloc::string::ToString;

    use io_free::io::Io;
    use io_managesieve::{
        coroutine::Managesieve,
        rfc5804::renamescript::*,
        send::{ManagesieveCommandFailure, ManagesieveCommandSendError},
    };

    use crate::scripted::{HANDLE, Step::*, script};

    const IO: Io<Managesieve> = Io::new();

    #[test]
    fn success_returns_ok() {
        let steps = [Write(b"RENAMESCRIPT \"foo\" \"bar\"\r\n"), Read(b"OK\r\n")];
        script(managesieve_script_rename(IO, HANDLE, "foo", "bar"), &steps).unwrap();
    }

    #[test]
    fn a_taken_name_returns_rejected_error() {
        let steps = [
            Write(b"RENAMESCRIPT \"baz\" \"bar\"\r\n"),
            Read(b"NO \"bar already exists\"\r\n"),
        ];
        let err = script(managesieve_script_rename(IO, HANDLE, "baz", "bar"), &steps).unwrap_err();

        let ManagesieveCommandFailure::Rejected(completion) = &err.failure else {
            panic!("expected Rejected, got {err:?}");
        };

        assert_eq!(completion.to_string(), "NO bar already exists");
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"RENAMESCRIPT \"foo\" \"bar\"\r\n"), Read(b"")];
        let err = script(managesieve_script_rename(IO, HANDLE, "foo", "bar"), &steps).unwrap_err();

        assert!(matches!(
            err.failure,
            ManagesieveCommandFailure::Send(ManagesieveCommandSendError::Eof)
        ));
    }
}

mod raw {
    use alloc::string::ToString;

    use io_free::io::Io;
    use io_managesieve::{
        coroutine::Managesieve,
        rfc5804::{raw::*, response::ManagesieveStatus},
        send::ManagesieveCommandSendError,
    };

    use crate::scripted::{HANDLE, Step::*, script};

    const IO: Io<Managesieve> = Io::new();

    #[test]
    fn adds_the_crlf_the_caller_left_out() {
        let steps = [Write(b"LISTSCRIPTS\r\n"), Read(b"OK\r\n")];
        script(managesieve_raw(IO, HANDLE, b"LISTSCRIPTS"), &steps).unwrap();
    }

    #[test]
    fn keeps_the_crlf_the_caller_wrote() {
        let steps = [Write(b"CAPABILITY\r\n"), Read(b"OK\r\n")];
        script(managesieve_raw(IO, HANDLE, b"CAPABILITY\r\n"), &steps).unwrap();
    }

    #[test]
    fn a_rejection_reaches_the_caller_as_a_response() {
        let steps = [
            Write(b"DELETESCRIPT \"baz\"\r\n"),
            Read(b"NO (ACTIVE) \"nope\"\r\n"),
        ];
        let raw = managesieve_raw(IO, HANDLE, b"DELETESCRIPT \"baz\"");
        let response = script(raw, &steps).unwrap();

        assert_eq!(response.completion.status, ManagesieveStatus::No);
        assert_eq!(response.completion.to_string(), "NO (ACTIVE) nope");
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"CAPABILITY\r\n"), Read(b"")];
        let err = script(managesieve_raw(IO, HANDLE, b"CAPABILITY"), &steps).unwrap_err();

        assert!(matches!(
            err,
            ManagesieveRawError::Send(ManagesieveCommandSendError::Eof)
        ));
    }
}
