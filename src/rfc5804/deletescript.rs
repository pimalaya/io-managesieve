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
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetOutput, NetYield},
//!     pump::{Pump, PumpState},
//! };
//! use io_managesieve::{
//!     coroutine::{Managesieve, ManagesieveOutput, ManagesieveYield},
//!     rfc5804::deletescript::managesieve_script_delete,
//!     send::MAX_RESPONSE,
//! };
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

/// Failure causes during the ManageSieve DELETESCRIPT exchange.
#[derive(Clone, Debug)]
pub enum ManagesieveScriptDeleteError {
    /// The server refused the deletion, ACTIVE and NONEXISTENT being
    /// the codes to expect.
    Rejected(ManagesieveCompletion),
    /// The underlying command exchange failed.
    Send(ManagesieveCommandSendError),
}

impl fmt::Display for ManagesieveScriptDeleteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(completion) => {
                write!(f, "ManageSieve DELETESCRIPT failed: {completion}")
            }
            Self::Send(_) => f.write_str("ManageSieve DELETESCRIPT failed"),
        }
    }
}

impl Error for ManagesieveScriptDeleteError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ManagesieveCommandSendError> for ManagesieveScriptDeleteError {
    fn from(err: ManagesieveCommandSendError) -> Self {
        Self::Send(err)
    }
}

/// Sends `DELETESCRIPT`, removing the script called `name`, and reads its
/// OK.
pub async fn managesieve_script_delete<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
    name: &str,
) -> Result<(), ManagesieveScriptDeleteError> {
    let cmd = ManagesieveScriptDeleteCommand {
        name: name.to_string(),
    };

    debug!("send deletescript");
    let response = managesieve_send(io, handle, cmd).await?;
    response
        .into_result()
        .map_err(ManagesieveScriptDeleteError::Rejected)?;

    debug!("script deleted");
    Ok(())
}

#[cfg(test)]
mod tests {
    use io_free::io::Io;

    use crate::{
        coroutine::{
            Managesieve,
            script::{HANDLE, Step::*, script},
        },
        rfc5804::{deletescript::*, response::ManagesieveResponseCode},
    };

    const IO: Io<Managesieve> = Io::new();

    #[test]
    fn success_returns_ok() {
        let steps = [Write(b"DELETESCRIPT \"foo\"\r\n"), Read(b"OK\r\n")];
        script(managesieve_script_delete(IO, HANDLE, "foo"), &steps).unwrap();
    }

    #[test]
    fn deleting_the_active_script_returns_rejected_error() {
        let steps = [
            Write(b"DELETESCRIPT \"baz\"\r\n"),
            Read(b"NO (ACTIVE) \"You may not delete an active script\"\r\n"),
        ];
        let err = script(managesieve_script_delete(IO, HANDLE, "baz"), &steps).unwrap_err();

        let ManagesieveScriptDeleteError::Rejected(completion) = err else {
            panic!("expected Rejected, got {err:?}");
        };

        assert_eq!(completion.code, Some(ManagesieveResponseCode::Active));
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"DELETESCRIPT \"foo\"\r\n"), Read(b"")];
        let err = script(managesieve_script_delete(IO, HANDLE, "foo"), &steps).unwrap_err();

        assert!(matches!(
            err,
            ManagesieveScriptDeleteError::Send(ManagesieveCommandSendError::Eof)
        ));
    }
}
