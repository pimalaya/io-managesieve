//! # CHECKSCRIPT
//!
//! The CHECKSCRIPT command, compiling a script without storing it
//! ([RFC 5804 section 2.12]).
//!
//! Everything PUTSCRIPT reports about validity, minus the storage: a NO
//! names the line at fault, an OK may carry WARNINGS, and the server is
//! explicitly forbidden from weighing the script against a quota. The
//! command needs the VERSION capability; a server predating RFC 5804
//! answers NO.
//!
//! [RFC 5804 section 2.12]: https://www.rfc-editor.org/rfc/rfc5804#section-2.12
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
//!     rfc5804::checkscript::managesieve_script_check,
//!     send::MAX_RESPONSE,
//! };
//! use io_net::{NetAnswer, NetOutput, NetReadParams, NetWriteParams, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:4190").unwrap();
//!
//! let io = Io::<Managesieve>::new();
//! let script = b"require [\"fileinto\"];\n";
//! let coroutine = pin!(managesieve_script_check(io, Handle(0), script));
//! let buffer = ReadBuffer::new(4096, 2 * MAX_RESPONSE);
//! let mut pump = Pump::<Managesieve, _, _>::new(coroutine, buffer);
//!
//! let warnings = loop {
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
//! println!("{warnings:?}");
//! ```

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use io_free::{buffer::Handle, io::Io};
use log::debug;

use crate::{coroutine::ManagesieveIo, send::*, utils::literal};

/// The CHECKSCRIPT command ([RFC 5804 section 2.12]).
///
/// [RFC 5804 section 2.12]: https://www.rfc-editor.org/rfc/rfc5804#section-2.12
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagesieveScriptCheckCommand {
    /// The script source, byte for byte.
    pub script: Vec<u8>,
}

impl From<ManagesieveScriptCheckCommand> for Vec<u8> {
    fn from(cmd: ManagesieveScriptCheckCommand) -> Vec<u8> {
        let mut bytes = b"CHECKSCRIPT ".to_vec();

        bytes.extend(literal(&cmd.script));
        bytes.extend_from_slice(b"\r\n");
        bytes
    }
}

/// Sends `CHECKSCRIPT`, compiling `script` without storing it, and
/// returns the warning text the server attached to a valid script, if
/// any.
///
/// A NO means the server refused the script, or does not know the
/// command.
pub async fn managesieve_script_check<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
    script: &[u8],
) -> Result<Option<String>, ManagesieveCommandError> {
    let cmd = ManagesieveScriptCheckCommand {
        script: script.to_vec(),
    };

    debug!("send checkscript");
    let response = managesieve_send_ok(io, handle, "CHECKSCRIPT", cmd).await?;

    debug!("script compiles");
    Ok(response.completion.warnings().map(str::to_string))
}
