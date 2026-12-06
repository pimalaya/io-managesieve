//! The UNAUTHENTICATE command, returning a session to the
//! non-authenticated state ([RFC 5804 section 2.14.1]).
//!
//! An extension rather than the core protocol, advertised as the
//! UNAUTHENTICATE capability. It is what lets one connection serve
//! several users in turn, since reauthenticating over an authenticated
//! session is otherwise forbidden. Any TLS or SASL security layer stays
//! in place, and the capabilities are re-read afterwards, OWNER and
//! LANGUAGE being per-user.
//!
//! [RFC 5804 section 2.14.1]: https://www.rfc-editor.org/rfc/rfc5804#section-2.14.1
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
//!     rfc5804::unauthenticate::managesieve_unauthenticate,
//!     send::MAX_RESPONSE,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:4190").unwrap();
//!
//! let io = Io::<Managesieve>::new();
//! let coroutine = pin!(managesieve_unauthenticate(io, Handle(0)));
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

/// The UNAUTHENTICATE command ([RFC 5804 section 2.14.1]).
///
/// [RFC 5804 section 2.14.1]: https://www.rfc-editor.org/rfc/rfc5804#section-2.14.1
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ManagesieveUnauthenticateCommand;

impl From<ManagesieveUnauthenticateCommand> for Vec<u8> {
    fn from(_: ManagesieveUnauthenticateCommand) -> Vec<u8> {
        b"UNAUTHENTICATE\r\n".to_vec()
    }
}

/// Failure causes during the ManageSieve UNAUTHENTICATE exchange.
#[derive(Clone, Debug)]
pub enum ManagesieveUnauthenticateError {
    /// The server refused the command, meaning it does not carry the
    /// extension or the session was not authenticated to begin with.
    Rejected(ManagesieveCompletion),
    /// The underlying command exchange failed.
    Send(ManagesieveCommandSendError),
}

impl fmt::Display for ManagesieveUnauthenticateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(completion) => {
                write!(f, "ManageSieve UNAUTHENTICATE failed: {completion}")
            }
            Self::Send(_) => f.write_str("ManageSieve UNAUTHENTICATE failed"),
        }
    }
}

impl Error for ManagesieveUnauthenticateError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ManagesieveCommandSendError> for ManagesieveUnauthenticateError {
    fn from(err: ManagesieveCommandSendError) -> Self {
        Self::Send(err)
    }
}

/// Sends `UNAUTHENTICATE` and reads its OK.
pub async fn managesieve_unauthenticate<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
) -> Result<(), ManagesieveUnauthenticateError> {
    debug!("send unauthenticate");
    let response = managesieve_send(io, handle, ManagesieveUnauthenticateCommand).await?;
    response
        .into_result()
        .map_err(ManagesieveUnauthenticateError::Rejected)?;

    debug!("session unauthenticated");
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
        rfc5804::unauthenticate::*,
    };

    const IO: Io<Managesieve> = Io::new();

    #[test]
    fn success_returns_ok() {
        let steps = [Write(b"UNAUTHENTICATE\r\n"), Read(b"OK\r\n")];
        script(managesieve_unauthenticate(IO, HANDLE), &steps).unwrap();
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let steps = [
            Write(b"UNAUTHENTICATE\r\n"),
            Read(b"NO \"Unknown command\"\r\n"),
        ];
        let err = script(managesieve_unauthenticate(IO, HANDLE), &steps).unwrap_err();

        let ManagesieveUnauthenticateError::Rejected(completion) = err else {
            panic!("expected Rejected, got {err:?}");
        };

        assert_eq!(completion.to_string(), "NO Unknown command");
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"UNAUTHENTICATE\r\n"), Read(b"")];
        let err = script(managesieve_unauthenticate(IO, HANDLE), &steps).unwrap_err();

        assert!(matches!(
            err,
            ManagesieveUnauthenticateError::Send(ManagesieveCommandSendError::Eof)
        ));
    }
}
