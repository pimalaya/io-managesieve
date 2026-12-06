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
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetOutput, NetYield},
//!     pump::{Pump, PumpState},
//! };
//! use io_managesieve::{
//!     coroutine::{Managesieve, ManagesieveOutput, ManagesieveYield},
//!     rfc5804::renamescript::managesieve_script_rename,
//!     send::MAX_RESPONSE,
//! };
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
//! ```

use core::{error::Error, fmt};

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use io_free::{io::Io, net::Handle};
use log::debug;

use crate::{
    coroutine::ManagesieveIo, rfc5804::response::ManagesieveCompletion, send::*, utils::string,
};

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

/// Failure causes during the ManageSieve RENAMESCRIPT exchange.
#[derive(Clone, Debug)]
pub enum ManagesieveScriptRenameError {
    /// The server refused the rename, NONEXISTENT and ALREADYEXISTS
    /// being the codes to expect, and a plain NO meaning the server
    /// does not know the command.
    Rejected(ManagesieveCompletion),
    /// The underlying command exchange failed.
    Send(ManagesieveCommandSendError),
}

impl fmt::Display for ManagesieveScriptRenameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(completion) => {
                write!(f, "ManageSieve RENAMESCRIPT failed: {completion}")
            }
            Self::Send(_) => f.write_str("ManageSieve RENAMESCRIPT failed"),
        }
    }
}

impl Error for ManagesieveScriptRenameError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ManagesieveCommandSendError> for ManagesieveScriptRenameError {
    fn from(err: ManagesieveCommandSendError) -> Self {
        Self::Send(err)
    }
}

/// Sends `RENAMESCRIPT`, renaming the script called `name` to
/// `new_name`, and reads its OK.
pub async fn managesieve_script_rename<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
    name: &str,
    new_name: &str,
) -> Result<(), ManagesieveScriptRenameError> {
    let cmd = ManagesieveScriptRenameCommand {
        name: name.to_string(),
        new_name: new_name.to_string(),
    };

    debug!("send renamescript");
    let response = managesieve_send(io, handle, cmd).await?;
    response
        .into_result()
        .map_err(ManagesieveScriptRenameError::Rejected)?;

    debug!("script renamed");
    Ok(())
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
        rfc5804::renamescript::*,
    };

    const IO: Io<Managesieve> = Io::new();

    #[test]
    fn success_returns_ok() {
        let steps = [Write(b"RENAMESCRIPT \"foo\" \"bar\"\r\n"), Read(b"OK\r\n")];
        script(managesieve_script_rename(IO, HANDLE, "foo", "bar"), &steps).unwrap();
    }

    #[test]
    fn a_taken_name_returns_rejected_error() {
        let steps = [
            Write(b"RENAMESCRIPT \"baz\" \"bar\"\r\n"),
            Read(b"NO \"bar already exists\"\r\n"),
        ];
        let err = script(managesieve_script_rename(IO, HANDLE, "baz", "bar"), &steps).unwrap_err();

        let ManagesieveScriptRenameError::Rejected(completion) = err else {
            panic!("expected Rejected, got {err:?}");
        };

        assert_eq!(completion.to_string(), "NO bar already exists");
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"RENAMESCRIPT \"foo\" \"bar\"\r\n"), Read(b"")];
        let err = script(managesieve_script_rename(IO, HANDLE, "foo", "bar"), &steps).unwrap_err();

        assert!(matches!(
            err,
            ManagesieveScriptRenameError::Send(ManagesieveCommandSendError::Eof)
        ));
    }
}
