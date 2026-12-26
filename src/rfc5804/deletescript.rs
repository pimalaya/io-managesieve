//! # DELETESCRIPT
//!
//! The DELETESCRIPT command, removing one stored script ([RFC 5804
//! section 2.10]).
//!
//! A server refuses to delete the active script, answering NO with the
//! ACTIVE code, so removing the script that filters incoming mail takes
//! a [`crate::rfc5804::setactive`] with no name first. A name that is
//! not there answers NO with NONEXISTENT.
//!
//! [RFC 5804 section 2.10]: https://www.rfc-editor.org/rfc/rfc5804#section-2.10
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
//!     rfc5804::deletescript::managesieve_script_delete,
//!     send::MAX_RESPONSE,
//! };
//! use io_net::{NetAnswer, NetOutput, NetReadParams, NetWriteParams, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:4190").unwrap();
//!
//! let io = Io::<Managesieve>::new();
//! let delete = managesieve_script_delete(io, Handle(0), "vacation");
//! let coroutine = pin!(delete);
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
    string::{String, ToString},
    vec::Vec,
};

use io_free::{buffer::Handle, io::Io};
use log::debug;

use crate::{coroutine::ManagesieveIo, send::*, utils::string};

/// The DELETESCRIPT command ([RFC 5804 section 2.10]).
///
/// [RFC 5804 section 2.10]: https://www.rfc-editor.org/rfc/rfc5804#section-2.10
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagesieveScriptDeleteCommand {
    /// The name of the script to remove.
    pub name: String,
}

impl From<ManagesieveScriptDeleteCommand> for Vec<u8> {
    fn from(cmd: ManagesieveScriptDeleteCommand) -> Vec<u8> {
        let mut bytes = b"DELETESCRIPT ".to_vec();

        bytes.extend(string(cmd.name.as_bytes()));
        bytes.extend_from_slice(b"\r\n");
        bytes
    }
}

/// Sends `DELETESCRIPT`, removing the script called `name`, and reads its
/// OK.
///
/// ACTIVE and NONEXISTENT are the codes to expect of a refusal.
pub async fn managesieve_script_delete<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
    name: &str,
) -> Result<(), ManagesieveCommandError> {
    let cmd = ManagesieveScriptDeleteCommand {
        name: name.to_string(),
    };

    debug!("send deletescript");
    managesieve_send_ok(io, handle, "DELETESCRIPT", cmd).await?;

    debug!("script deleted");
    Ok(())
}
