//! # Greeting
//!
//! The server greeting: the capability set a ManageSieve server sends
//! the moment a connection opens, and again once TLS is in place.
//!
//! Nothing is written first, so this is a read-only coroutine ([RFC
//! 5804 section 1.1]). It is also what reads the second capability
//! response, the one following a STARTTLS upgrade, since the two are
//! the same bytes on the wire and the same meaning: this is the server,
//! and this is what it can do.
//!
//! The greeting is refused when the server appends anything to it,
//! because a client is about to decide whether to upgrade to TLS and
//! bytes riding in the same segment would be replayed inside that
//! session. Nothing legitimate follows a greeting: the protocol answers
//! one command with one response, and the client has not spoken yet.
//!
//! [RFC 5804 section 1.1]: https://www.rfc-editor.org/rfc/rfc5804#section-1.1
//!
//! # Example
//!
//! The stream must be connected, and TLS negotiated when the transport is
//! implicit TLS.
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
//!     rfc5804::greeting::managesieve_greeting_get,
//!     send::MAX_RESPONSE,
//! };
//! use io_net::{NetAnswer, NetOutput, NetReadParams, NetWriteParams, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:4190").unwrap();
//!
//! let io = Io::<Managesieve>::new();
//! let coroutine = pin!(managesieve_greeting_get(io, Handle(0)));
//! let buffer = ReadBuffer::new(4096, 2 * MAX_RESPONSE);
//! let mut pump = Pump::<Managesieve, _, _>::new(coroutine, buffer);
//!
//! let capabilities = loop {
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
//! println!("{capabilities}");
//! ```

use core::{error::Error, fmt};

use io_free::{buffer::Handle, io::Io};
use log::debug;

use crate::{
    coroutine::ManagesieveIo,
    rfc5804::{
        capability::ManagesieveCapabilities,
        response::{ManagesieveCompletion, ManagesieveStatus},
    },
    send::*,
};

/// Failure causes while reading a ManageSieve greeting.
#[derive(Clone, Debug)]
pub enum ManagesieveGreetingGetError {
    /// The server greeted with NO or BYE, refusing the connection.
    Rejected(ManagesieveCompletion),
    /// The server sent bytes past the greeting.
    ///
    /// Nothing follows a greeting, so their presence means an attacker
    /// injected commands the server would replay inside the TLS session
    /// a STARTTLS upgrade is about to open. The bytes stay unread in the
    /// host's buffer: the stream must not be upgraded, nor that buffer
    /// read once it is.
    Injection,
    /// The underlying read failed.
    Send(ManagesieveCommandSendError),
}

impl fmt::Display for ManagesieveGreetingGetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(completion) => write!(f, "ManageSieve greeting failed: {completion}"),
            Self::Injection => {
                f.write_str("ManageSieve greeting carried trailing bytes: refusing the session")
            }
            Self::Send(_) => f.write_str("ManageSieve greeting failed"),
        }
    }
}

impl Error for ManagesieveGreetingGetError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ManagesieveCommandSendError> for ManagesieveGreetingGetError {
    fn from(err: ManagesieveCommandSendError) -> Self {
        Self::Send(err)
    }
}

/// Reads the greeting and returns the capabilities it advertises.
///
/// Fails with [`ManagesieveGreetingGetError::Injection`] when the host
/// holds bytes past it, before looking at its status.
pub async fn managesieve_greeting_get<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
) -> Result<ManagesieveCapabilities, ManagesieveGreetingGetError> {
    debug!("read greeting");
    let response = managesieve_response_read(io, handle).await?;

    if managesieve_unread(io, handle).await > 0 {
        return Err(ManagesieveGreetingGetError::Injection);
    }

    if response.completion.status != ManagesieveStatus::Ok {
        return Err(ManagesieveGreetingGetError::Rejected(response.completion));
    }

    let capabilities = ManagesieveCapabilities::parse(&response.data);
    debug!("greeting read");

    Ok(capabilities)
}
