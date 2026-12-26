//! # NOOP
//!
//! The NOOP command, a round trip that does nothing else ([RFC 5804
//! section 2.13]).
//!
//! Two uses: resetting the server's inactivity timer, and
//! resynchronising after a STARTTLS upgrade. The optional tag is what
//! makes the second one work, since the server echoes it back in the
//! TAG response code and a client can tell its own round trip from a
//! reply it did not ask for. The command needs the VERSION capability;
//! a server predating RFC 5804 answers NO.
//!
//! [RFC 5804 section 2.13]: https://www.rfc-editor.org/rfc/rfc5804#section-2.13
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
//!     rfc5804::noop::managesieve_noop,
//!     send::MAX_RESPONSE,
//! };
//! use io_net::{NetAnswer, NetOutput, NetReadParams, NetWriteParams, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:4190").unwrap();
//!
//! let io = Io::<Managesieve>::new();
//! let coroutine = pin!(managesieve_noop(io, Handle(0), Some("sync-1")));
//! let buffer = ReadBuffer::new(4096, 2 * MAX_RESPONSE);
//! let mut pump = Pump::<Managesieve, _, _>::new(coroutine, buffer);
//!
//! let tag = loop {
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
//! println!("{tag:?}");
//! ```

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use io_free::{buffer::Handle, io::Io};
use log::debug;

use crate::{
    coroutine::ManagesieveIo, rfc5804::response::ManagesieveResponseCode, send::*, utils::string,
};

/// The NOOP command ([RFC 5804 section 2.13]).
///
/// [RFC 5804 section 2.13]: https://www.rfc-editor.org/rfc/rfc5804#section-2.13
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ManagesieveNoopCommand {
    /// The string the server echoes back in the TAG response code.
    ///
    /// A server sends no TAG at all when the command carries none.
    pub tag: Option<String>,
}

impl From<ManagesieveNoopCommand> for Vec<u8> {
    fn from(cmd: ManagesieveNoopCommand) -> Vec<u8> {
        let mut bytes = b"NOOP".to_vec();

        if let Some(tag) = cmd.tag {
            bytes.push(b' ');
            bytes.extend(string(tag.as_bytes()));
        }

        bytes.extend_from_slice(b"\r\n");
        bytes
    }
}

/// Sends `NOOP`, asking the server to echo `tag` back when given, and
/// returns the tag the server echoed.
///
/// A NO means the server does not know the command.
pub async fn managesieve_noop<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
    tag: Option<&str>,
) -> Result<Option<String>, ManagesieveCommandError> {
    let cmd = ManagesieveNoopCommand {
        tag: tag.map(ToString::to_string),
    };

    debug!("send noop");
    let response = managesieve_send_ok(io, handle, "NOOP", cmd).await?;

    let tag = match response.completion.code {
        Some(ManagesieveResponseCode::Tag(tag)) => Some(tag),
        _ => None,
    };

    debug!("noop accepted");
    Ok(tag)
}
