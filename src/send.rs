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
//! A command with no failure of its own fails with
//! [`ManagesieveCommandError`], which names it and holds either the NO or
//! BYE that refused it, or the exchange that failed.
//!
//! Responses are framed in the host's read buffer and consumed one
//! logical line at a time, so the bytes past a completion stay unread for
//! the next exchange on the stream. The protocol answers one command
//! with exactly one response, so the lines already read when a command
//! is about to be written answer nothing: they are skipped, but for a BYE
//! closing the session, which ends the command unwritten. The greeting
//! and STARTTLS refuse unread bytes past their response (see
//! [`crate::rfc5804::greeting`] and [`crate::rfc5804::starttls`]).
//!
//! ManageSieve has no tags: a command failing after its write, on a
//! network failure, the end of the stream, a line that does not parse or
//! a response too large, leaves the rest of its response on the wire,
//! which would answer the next command. A host runs no command on that
//! stream again, nor on one whose session a BYE closed:
//! `ManagesieveClientError::is_connection_lost` (client feature) tells
//! both.

use core::{error::Error, fmt};

use alloc::vec::Vec;

use io_free::{
    io::Io,
    net::{Handle, NetError},
};
use log::{debug, trace};

use crate::{
    coroutine::ManagesieveIo,
    rfc5804::response::{
        MAX_LITERAL, ManagesieveCompletion, ManagesieveLine, ManagesieveResponse,
        ManagesieveResponseParseError, ManagesieveStatus,
    },
    utils::{LineScan, escape_byte_string, scan_line},
};

/// The bytes a single response may occupy before this crate gives up.
///
/// A response is a literal at most, plus the lines framing it. The
/// ceiling turns a server that never sends a CRLF into a failure rather
/// than an allocation that grows until the process dies. A response
/// longer than it fails whatever reads bring it: once its bytes reach it
/// before its completion, without reading on, so a host whose read buffer
/// holds that many bytes never refuses a read first, and when its
/// completion ends past it.
pub const MAX_RESPONSE: usize = MAX_LITERAL + 1024 * 1024;

/// Failure causes raised by the command exchange.
#[derive(Clone, Debug)]
pub enum ManagesieveCommandSendError {
    /// The stream reached EOF before a complete response arrived.
    Eof,
    /// The server sent more bytes than a single response may occupy.
    ResponseTooLarge,
    /// The bytes read could not be parsed as a ManageSieve response.
    ParseResponse(ManagesieveResponseParseError),
    /// The host failed a network request.
    ///
    /// The stream is then mid-exchange, an interruption included: close
    /// it.
    Net(NetError),
}

impl fmt::Display for ManagesieveCommandSendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Eof => f.write_str("Reached unexpected EOF on ManageSieve stream"),
            Self::ResponseTooLarge => {
                write!(f, "ManageSieve response exceeds {MAX_RESPONSE} bytes")
            }
            Self::ParseResponse(err) => fmt::Display::fmt(err, f),
            Self::Net(_) => f.write_str("ManageSieve command failed"),
        }
    }
}

impl Error for ManagesieveCommandSendError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ParseResponse(err) => err.source(),
            Self::Net(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ManagesieveResponseParseError> for ManagesieveCommandSendError {
    fn from(err: ManagesieveResponseParseError) -> Self {
        Self::ParseResponse(err)
    }
}

impl From<NetError> for ManagesieveCommandSendError {
    fn from(err: NetError) -> Self {
        match err {
            NetError::Eof => Self::Eof,
            err => Self::Net(err),
        }
    }
}

/// The failure of a command: which one, and how it failed.
///
/// It is the error of every command with no failure of its own, and what
/// the others hold in a variant.
#[derive(Clone, Debug)]
pub struct ManagesieveCommandError {
    /// The command as its failure names it, such as `GETSCRIPT`: a label
    /// for the message, not a key to match on.
    pub command: &'static str,
    /// How the command failed.
    pub failure: ManagesieveCommandFailure,
}

impl fmt::Display for ManagesieveCommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let command = self.command;

        match &self.failure {
            ManagesieveCommandFailure::Rejected(completion) => {
                write!(f, "ManageSieve {command} failed: {completion}")
            }
            ManagesieveCommandFailure::Send(_) => write!(f, "ManageSieve {command} failed"),
        }
    }
}

impl Error for ManagesieveCommandError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.failure {
            ManagesieveCommandFailure::Rejected(_) => None,
            ManagesieveCommandFailure::Send(err) => Some(err),
        }
    }
}

impl ManagesieveCommandError {
    /// The NO or BYE completion the server refused the command with.
    pub fn rejection(&self) -> Option<&ManagesieveCompletion> {
        match &self.failure {
            ManagesieveCommandFailure::Rejected(completion) => Some(completion),
            ManagesieveCommandFailure::Send(_) => None,
        }
    }
}

/// How a command fails.
#[derive(Clone, Debug)]
pub enum ManagesieveCommandFailure {
    /// The server refused the command with a NO, or closed the session
    /// with a BYE.
    Rejected(ManagesieveCompletion),
    /// The underlying command exchange failed.
    Send(ManagesieveCommandSendError),
}

/// Writes `command`, then reads its response.
///
/// The command is serialised whole, literals included, since the
/// non-synchronising literal ManageSieve gives clients needs no
/// continuation to travel. The lines already read before it is written
/// answer nothing and are skipped, but for a BYE: the session closed, so
/// the command is not written and the BYE is its completion. Only its
/// first line is traced: a literal after it carries a script, never
/// logged.
pub async fn managesieve_send<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
    command: impl Into<Vec<u8>>,
) -> Result<ManagesieveResponse, ManagesieveCommandSendError> {
    let bytes = command.into();

    if managesieve_drain(io, handle).await {
        debug!("session closed before the command, not sending it");
        return managesieve_response_read(io, handle).await;
    }

    let line = bytes
        .iter()
        .position(|byte| *byte == b'\n')
        .map_or(bytes.len(), |end| end + 1);

    trace!("send bytes: {}", escape_byte_string(&bytes[..line]));

    if line < bytes.len() {
        trace!("send {} more bytes", bytes.len() - line);
    }

    io.write_owned(handle, bytes).await?;
    debug!("command sent, awaiting response");

    managesieve_response_read(io, handle).await
}

/// Reads one response: its data lines, then its completion.
///
/// Consumes no byte past the completion, which stays unread for the
/// next exchange. Fails with
/// [`ManagesieveCommandSendError::ResponseTooLarge`] once the response
/// reaches [`MAX_RESPONSE`] bytes before its completion, or when its
/// completion ends past them.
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

/// Sends `command`, named `name` in its failure, and returns its response
/// on OK, or the failure of the command: its exchange that failed, or its
/// NO or BYE.
pub(crate) async fn managesieve_send_ok<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
    name: &'static str,
    command: impl Into<Vec<u8>>,
) -> Result<ManagesieveResponse, ManagesieveCommandError> {
    let failed = |failure| ManagesieveCommandError {
        command: name,
        failure,
    };

    let sent = managesieve_send(io, handle, command).await;
    let response = sent.map_err(|err| failed(ManagesieveCommandFailure::Send(err)))?;
    let accepted = response.into_result();

    accepted.map_err(|completion| failed(ManagesieveCommandFailure::Rejected(completion)))
}

/// Reads one logical line, a literal resuming it as many times as it
/// carries some, and consumes it.
///
/// `taken` counts the bytes of the lines of the same response read
/// before, this one added once read: the line fails with
/// [`ManagesieveCommandSendError::ResponseTooLarge`] when it reaches
/// [`MAX_RESPONSE`] together with them unended, or ends past it, so the
/// bound holds however the reads split the bytes. Each byte is searched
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
            Ok(Some((_, consumed))) if before.saturating_add(consumed) > MAX_RESPONSE => {
                Some(Err(ManagesieveCommandSendError::ResponseTooLarge))
            }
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

/// Skips the whole lines read before a command, or a client response of
/// AUTHENTICATE, is written, and tells whether a BYE waits.
///
/// They cannot answer what is not yet sent: a completion among them
/// would end its exchange before the server read it. A BYE is left for
/// the read and the caller writes nothing, the session being closed. A
/// line not read whole, or one that does not parse, is left for the
/// read, which fails on it.
pub(crate) async fn managesieve_drain<V: ManagesieveIo>(io: Io<V>, handle: Handle) -> bool {
    let drain = io.peek(handle, |mut view| {
        loop {
            let data = view.data();

            let Ok(Some((tokens, consumed))) = scan_line(data) else {
                return false;
            };

            match ManagesieveLine::from_tokens(tokens) {
                Ok(ManagesieveLine::Completion(completion))
                    if completion.status == ManagesieveStatus::Bye =>
                {
                    return true;
                }
                Ok(_) => {}
                Err(_) => return false,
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
    use core::pin::pin;

    use alloc::{vec, vec::Vec};

    use io_free::{
        buffer::ReadBuffer,
        io::Io,
        net::{NetError, NetYield},
        pump::{Pump, PumpState},
    };

    use crate::{
        coroutine::{
            Managesieve, ManagesieveYield,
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
                    request: ManagesieveYield::Net(NetYield::Read((handle, _))),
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
