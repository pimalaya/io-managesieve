//! # Raw passthrough
//!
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
//!     buffer::{Handle, ReadBuffer},
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_managesieve::{
//!     coroutine::{Managesieve, ManagesieveOutput, ManagesieveYield},
//!     rfc5804::raw::managesieve_raw,
//!     send::MAX_RESPONSE,
//! };
//! use io_net::{NetAnswer, NetOutput, NetReadParams, NetWriteParams, NetYield};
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
//!             ManagesieveYield::Net(NetYield::Write(NetWriteParams { bytes, .. })) => {
//!                 stream.write_all(&bytes).unwrap();
//!                 let written = NetOutput::Write(Ok(()));
//!                 answer.reply(ManagesieveOutput::Net(written));
//!             }
//!             ManagesieveYield::Net(NetYield::Read(NetReadParams { handle, .. })) => {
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

use io_free::{buffer::Handle, io::Io};
use log::debug;

use crate::{coroutine::ManagesieveIo, rfc5804::response::ManagesieveResponse, send::*};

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
