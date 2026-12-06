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
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetOutput, NetYield},
//!     pump::{Pump, PumpState},
//! };
//! use io_managesieve::{
//!     coroutine::{Managesieve, ManagesieveOutput, ManagesieveYield},
//!     rfc5804::listscripts::managesieve_script_list,
//!     send::MAX_RESPONSE,
//! };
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
//! for script in scripts {
//!     println!("{script}");
//! }
//! ```

use core::{error::Error, fmt};

use alloc::{string::String, vec::Vec};

use io_free::{io::Io, net::Handle};
use log::debug;

use crate::{
    coroutine::ManagesieveIo,
    rfc5804::response::{ManagesieveCompletion, ManagesieveDataLine},
    send::*,
};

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

/// Failure causes during the ManageSieve LISTSCRIPTS exchange.
#[derive(Clone, Debug)]
pub enum ManagesieveScriptListError {
    /// The server refused the command.
    Rejected(ManagesieveCompletion),
    /// The underlying command exchange failed.
    Send(ManagesieveCommandSendError),
}

impl fmt::Display for ManagesieveScriptListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(completion) => write!(f, "ManageSieve LISTSCRIPTS failed: {completion}"),
            Self::Send(_) => f.write_str("ManageSieve LISTSCRIPTS failed"),
        }
    }
}

impl Error for ManagesieveScriptListError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ManagesieveCommandSendError> for ManagesieveScriptListError {
    fn from(err: ManagesieveCommandSendError) -> Self {
        Self::Send(err)
    }
}

/// Sends `LISTSCRIPTS` and returns the scripts the server stores, the
/// active one marked.
pub async fn managesieve_script_list<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
) -> Result<Vec<ManagesieveScript>, ManagesieveScriptListError> {
    debug!("send listscripts");
    let response = managesieve_send(io, handle, ManagesieveScriptListCommand).await?;
    let response = response
        .into_result()
        .map_err(ManagesieveScriptListError::Rejected)?;

    let scripts: Vec<_> = response
        .data
        .iter()
        .filter_map(ManagesieveScript::parse)
        .collect();

    debug!("listed {} scripts", scripts.len());
    Ok(scripts)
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
        rfc5804::listscripts::*,
    };

    const IO: Io<Managesieve> = Io::new();

    #[test]
    fn success_returns_the_scripts_and_marks_the_active_one() {
        let steps = [
            Write(b"LISTSCRIPTS\r\n"),
            Read(b"\"summer_script\"\r\n{13}\r\nclever\"script\r\n\"main\" active\r\nOK\r\n"),
        ];
        let scripts = script(managesieve_script_list(IO, HANDLE), &steps).unwrap();

        assert_eq!(scripts.len(), 3);
        assert_eq!(scripts[0].to_string(), "summer_script");
        assert_eq!(scripts[1].name, "clever\"script");
        assert!(!scripts[1].active);
        assert_eq!(scripts[2].to_string(), "main (active)");
    }

    #[test]
    fn no_script_returns_an_empty_list() {
        let steps = [Write(b"LISTSCRIPTS\r\n"), Read(b"OK\r\n")];
        let scripts = script(managesieve_script_list(IO, HANDLE), &steps).unwrap();

        assert!(scripts.is_empty());
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let steps = [
            Write(b"LISTSCRIPTS\r\n"),
            Read(b"NO \"Authenticate first\"\r\n"),
        ];
        let err = script(managesieve_script_list(IO, HANDLE), &steps).unwrap_err();

        let ManagesieveScriptListError::Rejected(completion) = err else {
            panic!("expected Rejected, got {err:?}");
        };

        assert_eq!(completion.to_string(), "NO Authenticate first");
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"LISTSCRIPTS\r\n"), Read(b"")];
        let err = script(managesieve_script_list(IO, HANDLE), &steps).unwrap_err();

        assert!(matches!(
            err,
            ManagesieveScriptListError::Send(ManagesieveCommandSendError::Eof)
        ));
    }
}
