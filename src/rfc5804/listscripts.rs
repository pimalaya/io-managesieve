//! # LISTSCRIPTS
//!
//! The LISTSCRIPTS command, naming the scripts a user has stored ([RFC
//! 5804 section 2.7]).
//!
//! One data line per script, each a name and, on at most one of them,
//! the ACTIVE atom marking the script the server actually runs. A user
//! with no active script gets no marker at all, which is a state of its
//! own rather than an error: Sieve filtering is simply off.
//!
//! [RFC 5804 section 2.7]: https://www.rfc-editor.org/rfc/rfc5804#section-2.7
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
//!     rfc5804::listscripts::managesieve_script_list,
//!     send::MAX_RESPONSE,
//! };
//! use io_net::{NetAnswer, NetOutput, NetReadParams, NetWriteParams, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:4190").unwrap();
//!
//! let io = Io::<Managesieve>::new();
//! let coroutine = pin!(managesieve_script_list(io, Handle(0)));
//! let buffer = ReadBuffer::new(4096, 2 * MAX_RESPONSE);
//! let mut pump = Pump::<Managesieve, _, _>::new(coroutine, buffer);
//!
//! let scripts = loop {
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
//! for script in scripts {
//!     println!("{script}");
//! }
//! ```

use core::fmt;

use alloc::{string::String, vec::Vec};

use io_free::{buffer::Handle, io::Io};
use log::debug;

use crate::{coroutine::ManagesieveIo, rfc5804::response::ManagesieveDataLine, send::*};

/// One stored script, by name and by whether it is the active one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagesieveScript {
    /// The script name, decoded from the UTF-8 the specification asks
    /// for, with invalid sequences replaced.
    pub name: String,
    /// Whether this is the script the server runs on incoming mail.
    pub active: bool,
}

impl ManagesieveScript {
    /// Reads a script out of one LISTSCRIPTS data line.
    fn parse(line: &ManagesieveDataLine) -> Option<Self> {
        let name = String::from_utf8_lossy(line.string(0)?).into_owned();
        let active = line.has_atom("ACTIVE");

        Some(Self { name, active })
    }
}

impl fmt::Display for ManagesieveScript {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.active {
            true => write!(f, "{} (active)", self.name),
            false => f.write_str(&self.name),
        }
    }
}

/// The LISTSCRIPTS command ([RFC 5804 section 2.7]).
///
/// [RFC 5804 section 2.7]: https://www.rfc-editor.org/rfc/rfc5804#section-2.7
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ManagesieveScriptListCommand;

impl From<ManagesieveScriptListCommand> for Vec<u8> {
    fn from(_: ManagesieveScriptListCommand) -> Vec<u8> {
        b"LISTSCRIPTS\r\n".to_vec()
    }
}

/// Sends `LISTSCRIPTS` and returns the scripts the server stores, the
/// active one marked.
pub async fn managesieve_script_list<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
) -> Result<Vec<ManagesieveScript>, ManagesieveCommandError> {
    let cmd = ManagesieveScriptListCommand;

    debug!("send listscripts");
    let response = managesieve_send_ok(io, handle, "LISTSCRIPTS", cmd).await?;

    let scripts: Vec<_> = response
        .data
        .iter()
        .filter_map(ManagesieveScript::parse)
        .collect();

    debug!("listed {} scripts", scripts.len());
    Ok(scripts)
}
