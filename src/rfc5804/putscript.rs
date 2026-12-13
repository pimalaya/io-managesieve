//! # PUTSCRIPT
//!
//! The PUTSCRIPT command, uploading one script ([RFC 5804 section
//! 2.6]).
//!
//! The server compiles what it is given, so a NO here is a Sieve
//! syntax error rather than a transport failure, and its text names the
//! line at fault. An OK may still carry the WARNINGS code, which is a
//! script that compiled and is probably not what its author meant; the
//! coroutine returns that text so a caller can show it.
//!
//! Uploading replaces a script of the same name, and replacing the
//! active script changes what runs on incoming mail without any
//! SETACTIVE. Quotas are the server's, so a large script is worth a
//! [`crate::rfc5804::havespace`] first.
//!
//! [RFC 5804 section 2.6]: https://www.rfc-editor.org/rfc/rfc5804#section-2.6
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
//!     rfc5804::putscript::managesieve_script_put,
//!     send::MAX_RESPONSE,
//! };
//! use io_net::{NetAnswer, NetOutput, NetReadParams, NetWriteParams, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:4190").unwrap();
//!
//! let io = Io::<Managesieve>::new();
//! let script = b"require [\"fileinto\"];\n";
//! let put = managesieve_script_put(io, Handle(0), "main", script);
//! let coroutine = pin!(put);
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

use crate::{
    coroutine::ManagesieveIo,
    send::*,
    utils::{literal, string},
};

/// The PUTSCRIPT command ([RFC 5804 section 2.6]).
///
/// [RFC 5804 section 2.6]: https://www.rfc-editor.org/rfc/rfc5804#section-2.6
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagesieveScriptPutCommand {
    /// The name to store the script under.
    pub name: String,
    /// The script source, byte for byte.
    pub script: Vec<u8>,
}

impl From<ManagesieveScriptPutCommand> for Vec<u8> {
    fn from(cmd: ManagesieveScriptPutCommand) -> Vec<u8> {
        let mut bytes = b"PUTSCRIPT ".to_vec();

        bytes.extend(string(cmd.name.as_bytes()));
        bytes.push(b' ');
        bytes.extend(literal(&cmd.script));
        bytes.extend_from_slice(b"\r\n");
        bytes
    }
}

/// Sends `PUTSCRIPT`, storing `script` under `name`, and returns the
/// warning text the server attached to the accepted script, if any.
///
/// A NO refuses the script, whether for a syntax error or a quota.
pub async fn managesieve_script_put<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
    name: &str,
    script: &[u8],
) -> Result<Option<String>, ManagesieveCommandError> {
    let cmd = ManagesieveScriptPutCommand {
        name: name.to_string(),
        script: script.to_vec(),
    };

    debug!("send putscript");
    let response = managesieve_send_ok(io, handle, "PUTSCRIPT", cmd).await?;

    debug!("script stored");
    Ok(response.completion.warnings().map(str::to_string))
}
