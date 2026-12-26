//! # UNAUTHENTICATE
//!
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
//!     buffer::{Handle, ReadBuffer},
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_managesieve::{
//!     coroutine::{Managesieve, ManagesieveOutput, ManagesieveYield},
//!     rfc5804::unauthenticate::managesieve_unauthenticate,
//!     send::MAX_RESPONSE,
//! };
//! use io_net::{NetAnswer, NetOutput, NetReadParams, NetWriteParams, NetYield};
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
//! ```

use alloc::vec::Vec;

use io_free::{buffer::Handle, io::Io};
use log::debug;

use crate::{coroutine::ManagesieveIo, send::*};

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

/// Sends `UNAUTHENTICATE` and reads its OK.
///
/// A NO means the server does not carry the extension, or the session
/// was not authenticated to begin with.
pub async fn managesieve_unauthenticate<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
) -> Result<(), ManagesieveCommandError> {
    let cmd = ManagesieveUnauthenticateCommand;

    debug!("send unauthenticate");
    managesieve_send_ok(io, handle, "UNAUTHENTICATE", cmd).await?;

    debug!("session unauthenticated");
    Ok(())
}
