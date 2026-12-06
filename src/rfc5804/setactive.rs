//! The SETACTIVE command, choosing which script filters incoming mail
//! ([RFC 5804 section 2.8]).
//!
//! A user has zero or one active script, so activating one deactivates
//! whichever was active before. The empty name is the wire form of
//! turning Sieve off, which the coroutine takes as [`None`] rather than
//! as an empty string, and doing it twice is not an error.
//!
//! [RFC 5804 section 2.8]: https://www.rfc-editor.org/rfc/rfc5804#section-2.8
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
//!     rfc5804::setactive::managesieve_script_activate,
//!     send::MAX_RESPONSE,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:4190").unwrap();
//!
//! let io = Io::<Managesieve>::new();
//! let activate = managesieve_script_activate(io, Handle(0), Some("vacation"));
//! let coroutine = pin!(activate);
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

/// The SETACTIVE command ([RFC 5804 section 2.8]).
///
/// [RFC 5804 section 2.8]: https://www.rfc-editor.org/rfc/rfc5804#section-2.8
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ManagesieveScriptActivateCommand {
    /// The script to activate, or [`None`] to deactivate whichever is
    /// active, which travels as the empty name.
    pub name: Option<String>,
}

impl From<ManagesieveScriptActivateCommand> for Vec<u8> {
    fn from(cmd: ManagesieveScriptActivateCommand) -> Vec<u8> {
        let mut bytes = b"SETACTIVE ".to_vec();

        bytes.extend(string(cmd.name.unwrap_or_default().as_bytes()));
        bytes.extend_from_slice(b"\r\n");
        bytes
    }
}

/// Failure causes during the ManageSieve SETACTIVE exchange.
#[derive(Clone, Debug)]
pub enum ManagesieveScriptActivateError {
    /// The server refused the change, NONEXISTENT being the code to
    /// expect for a name that is not there.
    Rejected(ManagesieveCompletion),
    /// The underlying command exchange failed.
    Send(ManagesieveCommandSendError),
}

impl fmt::Display for ManagesieveScriptActivateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(completion) => write!(f, "ManageSieve SETACTIVE failed: {completion}"),
            Self::Send(_) => f.write_str("ManageSieve SETACTIVE failed"),
        }
    }
}

impl Error for ManagesieveScriptActivateError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ManagesieveCommandSendError> for ManagesieveScriptActivateError {
    fn from(err: ManagesieveCommandSendError) -> Self {
        Self::Send(err)
    }
}

/// Sends `SETACTIVE`, activating the script called `name`, or
/// deactivating whichever script is active when given [`None`].
pub async fn managesieve_script_activate<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
    name: Option<&str>,
) -> Result<(), ManagesieveScriptActivateError> {
    let cmd = ManagesieveScriptActivateCommand {
        name: name.map(ToString::to_string),
    };

    debug!("send setactive");
    let response = managesieve_send(io, handle, cmd).await?;
    response
        .into_result()
        .map_err(ManagesieveScriptActivateError::Rejected)?;

    debug!("active script set");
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
        rfc5804::{response::ManagesieveResponseCode, setactive::*},
    };

    const IO: Io<Managesieve> = Io::new();

    #[test]
    fn success_returns_ok() {
        let steps = [Write(b"SETACTIVE \"vacationscript\"\r\n"), Read(b"OK\r\n")];
        let activate = managesieve_script_activate(IO, HANDLE, Some("vacationscript"));
        script(activate, &steps).unwrap();
    }

    #[test]
    fn no_name_deactivates_through_the_empty_name() {
        let steps = [Write(b"SETACTIVE \"\"\r\n"), Read(b"OK\r\n")];
        script(managesieve_script_activate(IO, HANDLE, None), &steps).unwrap();
    }

    #[test]
    fn an_unknown_name_returns_rejected_error() {
        let steps = [
            Write(b"SETACTIVE \"baz\"\r\n"),
            Read(b"NO (NONEXISTENT) \"There is no script by that name\"\r\n"),
        ];
        let err = script(managesieve_script_activate(IO, HANDLE, Some("baz")), &steps).unwrap_err();

        let ManagesieveScriptActivateError::Rejected(completion) = err else {
            panic!("expected Rejected, got {err:?}");
        };

        assert_eq!(completion.code, Some(ManagesieveResponseCode::Nonexistent));
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"SETACTIVE \"main\"\r\n"), Read(b"")];
        let err = script(
            managesieve_script_activate(IO, HANDLE, Some("main")),
            &steps,
        )
        .unwrap_err();

        assert!(matches!(
            err,
            ManagesieveScriptActivateError::Send(ManagesieveCommandSendError::Eof)
        ));
    }
}
