//! # GETSCRIPT
//!
//! The GETSCRIPT command, downloading one stored script ([RFC 5804
//! section 2.9]).
//!
//! The script comes back as a single string, which a server of any size
//! sends as a literal, so the bytes reach the caller exactly as they
//! were stored. They stay bytes here: the specification puts a Sieve
//! script in UTF-8, and decoding it is the caller's decision rather
//! than a failure this coroutine can usefully raise.
//!
//! [RFC 5804 section 2.9]: https://www.rfc-editor.org/rfc/rfc5804#section-2.9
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
//!     rfc5804::getscript::managesieve_script_get,
//!     send::MAX_RESPONSE,
//! };
//! use io_net::{NetAnswer, NetOutput, NetReadParams, NetWriteParams, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:4190").unwrap();
//!
//! let io = Io::<Managesieve>::new();
//! let coroutine = pin!(managesieve_script_get(io, Handle(0), "vacation"));
//! let buffer = ReadBuffer::new(4096, 2 * MAX_RESPONSE);
//! let mut pump = Pump::<Managesieve, _, _>::new(coroutine, buffer);
//!
//! let script = loop {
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
//! println!("{}", String::from_utf8_lossy(&script));
//! ```

use core::{error::Error, fmt};

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use io_free::{buffer::Handle, io::Io};
use log::debug;

use crate::{coroutine::ManagesieveIo, send::*, utils::string};

/// Failure causes during the ManageSieve GETSCRIPT exchange.
#[derive(Clone, Debug)]
pub enum ManagesieveScriptGetError {
    /// The command failed, NONEXISTENT being the code to expect of a
    /// refusal for a name that is not there.
    Command(ManagesieveCommandError),
    /// The server answered OK without sending the script.
    MissingScript,
}

impl fmt::Display for ManagesieveScriptGetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Command(err) => fmt::Display::fmt(err, f),
            Self::MissingScript => {
                f.write_str("ManageSieve GETSCRIPT failed: server returned no script")
            }
        }
    }
}

impl Error for ManagesieveScriptGetError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Command(err) => err.source(),
            Self::MissingScript => None,
        }
    }
}

impl From<ManagesieveCommandError> for ManagesieveScriptGetError {
    fn from(err: ManagesieveCommandError) -> Self {
        Self::Command(err)
    }
}

/// The GETSCRIPT command ([RFC 5804 section 2.9]).
///
/// [RFC 5804 section 2.9]: https://www.rfc-editor.org/rfc/rfc5804#section-2.9
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagesieveScriptGetCommand {
    /// The name of the script to download.
    pub name: String,
}

impl From<ManagesieveScriptGetCommand> for Vec<u8> {
    fn from(cmd: ManagesieveScriptGetCommand) -> Vec<u8> {
        let mut bytes = b"GETSCRIPT ".to_vec();

        bytes.extend(string(cmd.name.as_bytes()));
        bytes.extend_from_slice(b"\r\n");
        bytes
    }
}

/// Sends `GETSCRIPT`, downloading the script called `name`, and returns
/// its bytes.
pub async fn managesieve_script_get<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
    name: &str,
) -> Result<Vec<u8>, ManagesieveScriptGetError> {
    let cmd = ManagesieveScriptGetCommand {
        name: name.to_string(),
    };

    debug!("send getscript");
    let response = managesieve_send_ok(io, handle, "GETSCRIPT", cmd).await?;

    let script = response.data.first().and_then(|line| line.string(0));

    let Some(script) = script else {
        return Err(ManagesieveScriptGetError::MissingScript);
    };

    debug!("downloaded {} bytes of script", script.len());
    Ok(script.to_vec())
}
