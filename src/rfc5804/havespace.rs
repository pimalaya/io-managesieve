//! # HAVESPACE
//!
//! The HAVESPACE command, asking whether a script would fit ([RFC 5804
//! section 2.5]).
//!
//! Both the name and the size travel, since a server weighs a
//! replacement differently from a new script. The answer is advisory:
//! disk conditions change between the question and the upload, so
//! PUTSCRIPT may still come back with a QUOTA code.
//!
//! A NO is the honest answer to the question rather than a transport
//! failure, and it reaches the caller as
//! [`ManagesieveCommandFailure::Rejected`] carrying the QUOTA code
//! naming which limit was hit.
//!
//! [RFC 5804 section 2.5]: https://www.rfc-editor.org/rfc/rfc5804#section-2.5
//!
//! # Example
//!
//! The stream must be ready: connected, TLS negotiated, the greeting read
//! and the session authenticated.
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
//!     rfc5804::havespace::managesieve_have_space,
//!     send::MAX_RESPONSE,
//! };
//! use io_net::{NetAnswer, NetOutput, NetReadParams, NetWriteParams, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:4190").unwrap();
//!
//! let io = Io::<Managesieve>::new();
//! let space = managesieve_have_space(io, Handle(0), "vacation", 1024);
//! let coroutine = pin!(space);
//! let buffer = ReadBuffer::new(4096, 2 * MAX_RESPONSE);
//! let mut pump = Pump::<Managesieve, _, _>::new(coroutine, buffer);
//!
//! let () = loop {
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
//! ```

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};

use io_free::{buffer::Handle, io::Io};
use log::debug;

use crate::{coroutine::ManagesieveIo, send::*, utils::string};

/// The HAVESPACE command ([RFC 5804 section 2.5]).
///
/// [RFC 5804 section 2.5]: https://www.rfc-editor.org/rfc/rfc5804#section-2.5
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagesieveHaveSpaceCommand {
    /// The name the script would be stored under.
    pub name: String,
    /// The size of the script in octets.
    pub size: u32,
}

impl From<ManagesieveHaveSpaceCommand> for Vec<u8> {
    fn from(cmd: ManagesieveHaveSpaceCommand) -> Vec<u8> {
        let mut bytes = b"HAVESPACE ".to_vec();

        bytes.extend(string(cmd.name.as_bytes()));
        bytes.extend_from_slice(format!(" {}\r\n", cmd.size).as_bytes());
        bytes
    }
}

/// Sends `HAVESPACE`, asking whether a script of `size` octets would fit
/// under `name`, and reads its OK.
///
/// A NO means the script would not fit, or the server refused the
/// question.
pub async fn managesieve_have_space<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
    name: &str,
    size: u32,
) -> Result<(), ManagesieveCommandError> {
    let cmd = ManagesieveHaveSpaceCommand {
        name: name.to_string(),
        size,
    };

    debug!("send havespace");
    managesieve_send_ok(io, handle, "HAVESPACE", cmd).await?;

    debug!("space available");
    Ok(())
}
