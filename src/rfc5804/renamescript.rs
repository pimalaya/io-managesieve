//! # RENAMESCRIPT
//!
//! The RENAMESCRIPT command, giving a stored script another name ([RFC
//! 5804 section 2.11]).
//!
//! Renaming the active script keeps it active, which is what makes the
//! command worth having: the five-step emulation the specification
//! spells out for servers lacking it (list, get, put, activate, delete)
//! leaves a window where nothing is active. The command needs the
//! VERSION capability; a server predating RFC 5804 answers NO, and a
//! caller that must support one falls back to that sequence itself.
//!
//! [RFC 5804 section 2.11]: https://www.rfc-editor.org/rfc/rfc5804#section-2.11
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
//!     rfc5804::renamescript::managesieve_script_rename,
//!     send::MAX_RESPONSE,
//! };
//! use io_net::{NetAnswer, NetOutput, NetReadParams, NetWriteParams, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:4190").unwrap();
//!
//! let io = Io::<Managesieve>::new();
//! let rename = managesieve_script_rename(io, Handle(0), "old", "new");
//! let coroutine = pin!(rename);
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

/// The RENAMESCRIPT command ([RFC 5804 section 2.11]).
///
/// [RFC 5804 section 2.11]: https://www.rfc-editor.org/rfc/rfc5804#section-2.11
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagesieveScriptRenameCommand {
    /// The name the script has now.
    pub name: String,
    /// The name it should have.
    pub new_name: String,
}

impl From<ManagesieveScriptRenameCommand> for Vec<u8> {
    fn from(cmd: ManagesieveScriptRenameCommand) -> Vec<u8> {
        let mut bytes = b"RENAMESCRIPT ".to_vec();

        bytes.extend(string(cmd.name.as_bytes()));
        bytes.push(b' ');
        bytes.extend(string(cmd.new_name.as_bytes()));
        bytes.extend_from_slice(b"\r\n");
        bytes
    }
}

/// Sends `RENAMESCRIPT`, renaming the script called `name` to
/// `new_name`, and reads its OK.
///
/// NONEXISTENT and ALREADYEXISTS are the codes to expect of a refusal,
/// and a plain NO means the server does not know the command.
pub async fn managesieve_script_rename<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
    name: &str,
    new_name: &str,
) -> Result<(), ManagesieveCommandError> {
    let cmd = ManagesieveScriptRenameCommand {
        name: name.to_string(),
        new_name: new_name.to_string(),
    };

    debug!("send renamescript");
    managesieve_send_ok(io, handle, "RENAMESCRIPT", cmd).await?;

    debug!("script renamed");
    Ok(())
}
