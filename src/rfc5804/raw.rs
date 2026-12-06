//! A passthrough for commands this crate does not model.
//!
//! What goes out is what the caller wrote, and what comes back is the
//! parsed response rather than an interpretation of it: no status is
//! turned into an error, so a NO reaches the caller as a NO. The
//! framing is still read properly, literals included, which is the part
//! a caller cannot reasonably redo by hand.
//!
//! The command travels as one write, so a command carrying a literal is
//! passed whole, marker and octets together, and the CRLF closing it is
//! added when the caller left it out. Nothing here checks the grammar:
//! a malformed command desynchronises the session exactly as it would
//! against a telnet client.
//!
//! # Example
//!
//! The stream must be ready: connected and the greeting read.
//!
//! ```rust,no_run
//! use std::{
//!     io::{Read, Write},
//!     net::TcpStream,
//!     pin::pin,
//! };
//!
//! use io_free::{
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetOutput, NetYield},
//!     pump::{Pump, PumpState},
//! };
//! use io_managesieve::{
//!     coroutine::{Managesieve, ManagesieveOutput, ManagesieveYield},
//!     rfc5804::raw::managesieve_raw,
//!     send::MAX_RESPONSE,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:4190").unwrap();
//!
//! let io = Io::<Managesieve>::new();
//! let coroutine = pin!(managesieve_raw(io, Handle(0), b"CAPABILITY"));
//! let buffer = ReadBuffer::new(4096, 2 * MAX_RESPONSE);
//! let mut pump = Pump::<Managesieve, _, _>::new(coroutine, buffer);
//!
//! let response = loop {
//!     match pump.resume() {
//!         PumpState::Yielded {
//!             request,
//!             mut answer,
//!         } => match request {
//!             ManagesieveYield::Net(NetYield::Write((_, bytes))) => {
//!                 stream.write_all(&bytes).unwrap();
//!                 let written = NetOutput::Write(Ok(()));
//!                 answer.reply(ManagesieveOutput::Net(written));
//!             }
//!             ManagesieveYield::Net(NetYield::Read((handle, _))) => {
//!                 let spare = answer.spare(handle).unwrap();
//!                 let n = stream.read(spare).unwrap();
//!                 answer.filled(handle, n);
//!             }
//!             _ => unreachable!("a command only reads and writes"),
//!         },
//!         PumpState::Complete(output) => break output.unwrap(),
//!     }
//! };
//!
//! println!("{response}");
//! ```

use core::{error::Error, fmt};

use alloc::vec::Vec;

use io_free::{io::Io, net::Handle};
use log::debug;

use crate::{coroutine::ManagesieveIo, rfc5804::response::ManagesieveResponse, send::*};

/// An arbitrary command line, CRLF added when it is missing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagesieveRawCommand {
    /// The command bytes, without their terminating CRLF.
    pub command: Vec<u8>,
}

impl From<ManagesieveRawCommand> for Vec<u8> {
    fn from(cmd: ManagesieveRawCommand) -> Vec<u8> {
        let mut bytes = cmd.command;

        if !bytes.ends_with(b"\r\n") {
            bytes.extend_from_slice(b"\r\n");
        }

        bytes
    }
}

/// Failure causes during a raw ManageSieve exchange.
#[derive(Clone, Debug)]
pub enum ManagesieveRawError {
    /// The underlying command exchange failed.
    ///
    /// There is no rejection variant: a NO or BYE is part of what the
    /// caller asked to see, so it travels in the response rather than
    /// in an error.
    Send(ManagesieveCommandSendError),
}

impl fmt::Display for ManagesieveRawError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Send(_) => f.write_str("ManageSieve raw command failed"),
        }
    }
}

impl Error for ManagesieveRawError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
        }
    }
}

impl From<ManagesieveCommandSendError> for ManagesieveRawError {
    fn from(err: ManagesieveCommandSendError) -> Self {
        Self::Send(err)
    }
}

/// Sends `command`, adding the CRLF when it is missing, and returns the
/// response verbatim, a NO or a BYE included.
pub async fn managesieve_raw<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
    command: &[u8],
) -> Result<ManagesieveResponse, ManagesieveRawError> {
    let cmd = ManagesieveRawCommand {
        command: command.to_vec(),
    };

    debug!("send raw command");
    let response = managesieve_send(io, handle, cmd).await?;

    debug!("raw response read");
    Ok(response)
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use io_free::io::Io;

    use crate::{
        coroutine::{
            Managesieve,
            script::{HANDLE, Step::*, script},
        },
        rfc5804::{raw::*, response::ManagesieveStatus},
    };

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
