//! The HAVESPACE command, asking whether a script would fit ([RFC 5804
//! section 2.5]).
//!
//! Both the name and the size travel, since a server weighs a
//! replacement differently from a new script. The answer is advisory:
//! disk conditions change between the question and the upload, so
//! PUTSCRIPT may still come back with a QUOTA code.
//!
//! A NO is the honest answer to the question rather than a transport
//! failure, and it reaches the caller as
//! [`ManagesieveHaveSpaceError::Rejected`] carrying the QUOTA code
//! naming which limit was hit.
//!
//! [RFC 5804 section 2.5]: https://www.rfc-editor.org/rfc/rfc5804#section-2.5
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
//!     rfc5804::havespace::managesieve_have_space,
//!     send::MAX_RESPONSE,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:4190").unwrap();
//!
//! let io = Io::<Managesieve>::new();
//! let space = managesieve_have_space(io, Handle(0), "vacation", 1024);
//! let coroutine = pin!(space);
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
    format,
    string::{String, ToString},
    vec::Vec,
};

use io_free::{io::Io, net::Handle};
use log::debug;

use crate::{
    coroutine::ManagesieveIo, rfc5804::response::ManagesieveCompletion, send::*, utils::string,
};

/// The HAVESPACE command ([RFC 5804 section 2.5]).
///
/// [RFC 5804 section 2.5]: https://www.rfc-editor.org/rfc/rfc5804#section-2.5
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagesieveHaveSpaceCommand {
    /// The name the script would be stored under.
    pub name: String,
    /// The size of the script in octets.
    pub size: u32,
}

impl From<ManagesieveHaveSpaceCommand> for Vec<u8> {
    fn from(cmd: ManagesieveHaveSpaceCommand) -> Vec<u8> {
        let mut bytes = b"HAVESPACE ".to_vec();

        bytes.extend(string(cmd.name.as_bytes()));
        bytes.extend_from_slice(format!(" {}\r\n", cmd.size).as_bytes());
        bytes
    }
}

/// Failure causes during the ManageSieve HAVESPACE exchange.
#[derive(Clone, Debug)]
pub enum ManagesieveHaveSpaceError {
    /// The script would not fit, or the server refused the question.
    Rejected(ManagesieveCompletion),
    /// The underlying command exchange failed.
    Send(ManagesieveCommandSendError),
}

impl fmt::Display for ManagesieveHaveSpaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(completion) => write!(f, "ManageSieve HAVESPACE failed: {completion}"),
            Self::Send(_) => f.write_str("ManageSieve HAVESPACE failed"),
        }
    }
}

impl Error for ManagesieveHaveSpaceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ManagesieveCommandSendError> for ManagesieveHaveSpaceError {
    fn from(err: ManagesieveCommandSendError) -> Self {
        Self::Send(err)
    }
}

/// Sends `HAVESPACE`, asking whether a script of `size` octets would fit
/// under `name`, and reads its OK.
pub async fn managesieve_have_space<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
    name: &str,
    size: u32,
) -> Result<(), ManagesieveHaveSpaceError> {
    let cmd = ManagesieveHaveSpaceCommand {
        name: name.to_string(),
        size,
    };

    debug!("send havespace");
    let response = managesieve_send(io, handle, cmd).await?;
    response
        .into_result()
        .map_err(ManagesieveHaveSpaceError::Rejected)?;

    debug!("space available");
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
        rfc5804::{
            havespace::*,
            response::{ManagesieveQuota, ManagesieveResponseCode},
        },
    };

    const IO: Io<Managesieve> = Io::new();

    #[test]
    fn success_returns_ok() {
        let steps = [Write(b"HAVESPACE \"foobar\" 435\r\n"), Read(b"OK\r\n")];
        script(managesieve_have_space(IO, HANDLE, "foobar", 435), &steps).unwrap();
    }

    #[test]
    fn a_quota_returns_rejected_error_naming_the_limit() {
        let steps = [
            Write(b"HAVESPACE \"myscript\" 999999\r\n"),
            Read(b"NO (QUOTA/MAXSIZE) \"Quota exceeded\"\r\n"),
        ];
        let space = managesieve_have_space(IO, HANDLE, "myscript", 999999);
        let err = script(space, &steps).unwrap_err();

        let ManagesieveHaveSpaceError::Rejected(completion) = err else {
            panic!("expected Rejected, got {err:?}");
        };

        assert_eq!(
            completion.code,
            Some(ManagesieveResponseCode::Quota(Some(
                ManagesieveQuota::MaxSize
            )))
        );
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"HAVESPACE \"foobar\" 1\r\n"), Read(b"")];
        let err = script(managesieve_have_space(IO, HANDLE, "foobar", 1), &steps).unwrap_err();

        assert!(matches!(
            err,
            ManagesieveHaveSpaceError::Send(ManagesieveCommandSendError::Eof)
        ));
    }
}
