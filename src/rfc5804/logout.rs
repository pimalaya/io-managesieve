//! The LOGOUT command, ending a session cleanly ([RFC 5804 section
//! 2.3]).
//!
//! The server answers OK and closes. Waiting for that OK before closing
//! the socket is what keeps the connection out of the server's TIME_WAIT
//! state, so the coroutine reads it rather than writing and walking
//! away.
//!
//! [RFC 5804 section 2.3]: https://www.rfc-editor.org/rfc/rfc5804#section-2.3
//!
//! # Example
//!
//! The stream must be ready: connected and the greeting read.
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
//!     rfc5804::logout::managesieve_logout,
//!     send::MAX_RESPONSE,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:4190").unwrap();
//!
//! let io = Io::<Managesieve>::new();
//! let coroutine = pin!(managesieve_logout(io, Handle(0)));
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

use alloc::vec::Vec;

use io_free::{io::Io, net::Handle};
use log::debug;

use crate::{coroutine::ManagesieveIo, rfc5804::response::ManagesieveCompletion, send::*};

/// The LOGOUT command ([RFC 5804 section 2.3]).
///
/// [RFC 5804 section 2.3]: https://www.rfc-editor.org/rfc/rfc5804#section-2.3
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ManagesieveLogoutCommand;

impl From<ManagesieveLogoutCommand> for Vec<u8> {
    fn from(_: ManagesieveLogoutCommand) -> Vec<u8> {
        b"LOGOUT\r\n".to_vec()
    }
}

/// Failure causes during the ManageSieve LOGOUT exchange.
#[derive(Clone, Debug)]
pub enum ManagesieveLogoutError {
    /// The server answered something other than OK, which the
    /// specification says it must not.
    Rejected(ManagesieveCompletion),
    /// The underlying command exchange failed.
    Send(ManagesieveCommandSendError),
}

impl fmt::Display for ManagesieveLogoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(completion) => write!(f, "ManageSieve LOGOUT failed: {completion}"),
            Self::Send(_) => f.write_str("ManageSieve LOGOUT failed"),
        }
    }
}

impl Error for ManagesieveLogoutError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ManagesieveCommandSendError> for ManagesieveLogoutError {
    fn from(err: ManagesieveCommandSendError) -> Self {
        Self::Send(err)
    }
}

/// Sends `LOGOUT` and reads its OK.
pub async fn managesieve_logout<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
) -> Result<(), ManagesieveLogoutError> {
    debug!("send logout");
    let response = managesieve_send(io, handle, ManagesieveLogoutCommand).await?;
    response
        .into_result()
        .map_err(ManagesieveLogoutError::Rejected)?;

    debug!("session closed");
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
        rfc5804::logout::*,
    };

    const IO: Io<Managesieve> = Io::new();

    #[test]
    fn success_returns_ok() {
        let steps = [Write(b"LOGOUT\r\n"), Read(b"OK\r\n")];
        script(managesieve_logout(IO, HANDLE), &steps).unwrap();
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let steps = [Write(b"LOGOUT\r\n"), Read(b"NO \"what\"\r\n")];
        let err = script(managesieve_logout(IO, HANDLE), &steps).unwrap_err();

        let ManagesieveLogoutError::Rejected(completion) = err else {
            panic!("expected Rejected, got {err:?}");
        };

        assert_eq!(completion.to_string(), "NO what");
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"LOGOUT\r\n"), Read(b"")];
        let err = script(managesieve_logout(IO, HANDLE), &steps).unwrap_err();

        assert!(matches!(
            err,
            ManagesieveLogoutError::Send(ManagesieveCommandSendError::Eof)
        ));
    }
}
