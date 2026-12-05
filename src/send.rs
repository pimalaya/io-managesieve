//! The command exchange every coroutine of this crate runs on: read one
//! response, or write one command then read its response.
//!
//! [`managesieve_response_read`] owns the read side alone, because the
//! greeting and the capabilities following a TLS upgrade arrive
//! unprompted: nothing is written first. [`managesieve_send`] is that
//! read with a write in front of it, which is every other command but
//! AUTHENTICATE, whose exchange reads a line at a time to answer each
//! challenge before the response is over.
//!
//! Responses are framed in the host's read buffer and consumed one
//! logical line at a time, so the bytes past a completion stay unread for
//! the next exchange on the stream. The protocol answers one command
//! with exactly one response, so the lines already read when a command
//! is about to be written answer nothing: they are skipped, but for a BYE
//! closing the session. The greeting and STARTTLS refuse unread bytes
//! past their response (see [`crate::rfc5804::greeting`] and
//! [`crate::rfc5804::starttls`]).

use alloc::vec::Vec;

use io_free::{
    io::Io,
    net::{Handle, NetError},
};
use log::{debug, trace};
use thiserror::Error;

use crate::{
    coroutine::ManagesieveIo,
    rfc5804::response::{
        MAX_LITERAL, ManagesieveLine, ManagesieveResponse, ManagesieveResponseParseError,
        ManagesieveStatus,
    },
    utils::{LineScan, escape_byte_string, scan_line},
};

/// The bytes a single response may occupy before this crate gives up.
///
/// A response is a literal at most, plus the lines framing it. The
/// ceiling turns a server that never sends a CRLF into a failure rather
/// than an allocation that grows until the process dies. A response
/// reaching it before its completion fails without reading on, so a host
/// whose read buffer holds that many bytes never refuses a read first.
pub const MAX_RESPONSE: usize = MAX_LITERAL + 1024 * 1024;

/// Failure causes raised by the command exchange.
#[derive(Clone, Debug, Error)]
pub enum ManagesieveCommandSendError {
    /// The stream reached EOF before a complete response arrived.
    #[error("Reached unexpected EOF on ManageSieve stream")]
    Eof,
    /// The server sent more bytes than a single response may occupy.
    #[error("ManageSieve response exceeds {MAX_RESPONSE} bytes")]
    ResponseTooLarge,
    /// The bytes read could not be parsed as a ManageSieve response.
    #[error(transparent)]
    ParseResponse(#[from] ManagesieveResponseParseError),
    /// The host failed a network request.
    ///
    /// The stream is then mid-exchange, an interruption included: close
    /// it.
    #[error("ManageSieve network request failed")]
    Net(#[source] NetError),
}

impl From<NetError> for ManagesieveCommandSendError {
    fn from(err: NetError) -> Self {
        match err {
            NetError::Eof => Self::Eof,
            err => Self::Net(err),
        }
    }
}

/// Writes `command`, then reads its response.
///
/// The command is serialised whole, literals included, since the
/// non-synchronising literal ManageSieve gives clients needs no
/// continuation to travel. The lines already read before it is written
/// answer nothing and are skipped, but for a BYE, which the read takes as
/// the completion closing the session.
pub async fn managesieve_send<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
    command: impl Into<Vec<u8>>,
) -> Result<ManagesieveResponse, ManagesieveCommandSendError> {
    let bytes = command.into();

    managesieve_drain(io, handle).await;

    trace!("send bytes: {}", escape_byte_string(&bytes));
    io.write_owned(handle, bytes).await?;
    debug!("command sent, awaiting response");

    managesieve_response_read(io, handle).await
}

/// Reads one response: its data lines, then its completion.
///
/// Consumes no byte past the completion, which stays unread for the
/// next exchange. Fails with
/// [`ManagesieveCommandSendError::ResponseTooLarge`] once the response
/// reaches [`MAX_RESPONSE`] bytes before its completion.
pub async fn managesieve_response_read<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
) -> Result<ManagesieveResponse, ManagesieveCommandSendError> {
    let mut data = Vec::new();
    let mut taken = 0;

    loop {
        match managesieve_line_read(io, handle, &mut taken, true).await? {
            ManagesieveLine::Data(line) => data.push(line),
            ManagesieveLine::Completion(completion) => {
                let response = ManagesieveResponse { data, completion };
                debug!("response complete");
                trace!("{response:?}");
                return Ok(response);
            }
        }

        if taken >= MAX_RESPONSE {
            return Err(ManagesieveCommandSendError::ResponseTooLarge);
        }
    }
}

/// Reads one logical line, a literal resuming it as many times as it
/// carries some, and consumes it.
///
/// `taken` counts the bytes of the lines of the same response read
/// before, this one added once read: the line fails with
/// [`ManagesieveCommandSendError::ResponseTooLarge`] when it reaches
/// [`MAX_RESPONSE`] together with them unended. Each byte is searched
/// for a line ending, lexed and copied once, however many reads the line
/// takes. `trace_bytes` says whether the bytes read are traced, or only
/// their count.
pub(crate) async fn managesieve_line_read<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
    taken: &mut usize,
    trace_bytes: bool,
) -> Result<ManagesieveLine, ManagesieveCommandSendError> {
    let before = *taken;
    let mut scan = LineScan::default();
    let mut traced = 0;

    let read = io.read_until(handle, |mut view| {
        let data = view.data();

        if let Some(fresh) = data.get(traced..).filter(|fresh| !fresh.is_empty()) {
            match trace_bytes {
                true => trace!("read bytes: {}", escape_byte_string(fresh)),
                false => trace!("read {} bytes", fresh.len()),
            }
        }

        traced = data.len();

        match scan.scan(data) {
            Ok(Some((tokens, consumed))) => {
                view.consume(consumed);
                Some(Ok((tokens, consumed)))
            }
            Ok(None) if before.saturating_add(data.len()) >= MAX_RESPONSE => {
                Some(Err(ManagesieveCommandSendError::ResponseTooLarge))
            }
            Ok(None) => None,
            Err(err) => Some(Err(err.into())),
        }
    });

    let (tokens, consumed) = read.await??;
    *taken = before.saturating_add(consumed);

    Ok(ManagesieveLine::from_tokens(tokens)?)
}

/// Skips the whole lines read before a command is written.
///
/// They cannot answer a command not yet sent: a completion among them
/// would end its exchange before the server read it. A BYE is left for
/// the read, and so is a line not read whole, or one that does not
/// parse, the read failing on it.
pub(crate) async fn managesieve_drain<V: ManagesieveIo>(io: Io<V>, handle: Handle) {
    let drain = io.peek(handle, |mut view| {
        loop {
            let data = view.data();

            let Ok(Some((tokens, consumed))) = scan_line(data) else {
                return;
            };

            match ManagesieveLine::from_tokens(tokens) {
                Ok(ManagesieveLine::Completion(completion))
                    if completion.status == ManagesieveStatus::Bye =>
                {
                    return;
                }
                Ok(_) => {}
                Err(_) => return,
            }

            debug!("skipping a line read before its command");
            trace!("{}", escape_byte_string(&data[..consumed]));
            view.consume(consumed);
        }
    });

    drain.await
}

/// The number of bytes read and left unread on `handle`.
///
/// Before a TLS upgrade, any is an injection.
pub(crate) async fn managesieve_unread<V: ManagesieveIo>(io: Io<V>, handle: Handle) -> usize {
    io.peek(handle, |view| view.data().len()).await
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use io_free::{io::Io, net::NetError};

    use crate::{
        coroutine::{
            Managesieve,
            script::{HANDLE, Step::*, run, script},
        },
        rfc5804::response::{ManagesieveResponseParseError, ManagesieveStatus},
        send::*,
    };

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
    /// it as its completion rather than waiting for one.
    #[test]
    fn a_bye_read_before_the_command_ends_it() {
        let steps = [
            Write(b"NOOP\r\n"),
            Read(b"OK\r\nBYE \"shutting down\"\r\n"),
            Write(b"NOOP\r\n"),
        ];
        let sends = async {
            managesieve_send(IO, HANDLE, Ping).await.unwrap();
            managesieve_send(IO, HANDLE, Ping).await
        };
        let response = script(sends, &steps).unwrap();

        assert_eq!(response.completion.status, ManagesieveStatus::Bye);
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
}
