//! The NOOP command, a round trip that does nothing else ([RFC 5804
//! section 2.13]).
//!
//! Two uses: resetting the server's inactivity timer, and
//! resynchronising after a STARTTLS upgrade. The optional tag is what
//! makes the second one work, since the server echoes it back in the
//! TAG response code and a client can tell its own round trip from a
//! reply it did not ask for. The command needs the VERSION capability;
//! a server predating RFC 5804 answers NO.
//!
//! [RFC 5804 section 2.13]: https://www.rfc-editor.org/rfc/rfc5804#section-2.13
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
//!     rfc5804::noop::managesieve_noop,
//!     send::MAX_RESPONSE,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:4190").unwrap();
//!
//! let io = Io::<Managesieve>::new();
//! let coroutine = pin!(managesieve_noop(io, Handle(0), Some("sync-1")));
//! let buffer = ReadBuffer::new(4096, 2 * MAX_RESPONSE);
//! let mut pump = Pump::<Managesieve, _, _>::new(coroutine, buffer);
//!
//! let tag = loop {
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
//! println!("{tag:?}");
//! ```

use core::{error::Error, fmt};

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use io_free::{io::Io, net::Handle};
use log::debug;

use crate::{
    coroutine::ManagesieveIo,
    rfc5804::response::{ManagesieveCompletion, ManagesieveResponseCode},
    send::*,
    utils::string,
};

/// The NOOP command ([RFC 5804 section 2.13]).
///
/// [RFC 5804 section 2.13]: https://www.rfc-editor.org/rfc/rfc5804#section-2.13
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ManagesieveNoopCommand {
    /// The string the server echoes back in the TAG response code.
    ///
    /// A server sends no TAG at all when the command carries none.
    pub tag: Option<String>,
}

impl From<ManagesieveNoopCommand> for Vec<u8> {
    fn from(cmd: ManagesieveNoopCommand) -> Vec<u8> {
        let mut bytes = b"NOOP".to_vec();

        if let Some(tag) = cmd.tag {
            bytes.push(b' ');
            bytes.extend(string(tag.as_bytes()));
        }

        bytes.extend_from_slice(b"\r\n");
        bytes
    }
}

/// Failure causes during the ManageSieve NOOP exchange.
#[derive(Clone, Debug)]
pub enum ManagesieveNoopError {
    /// The server refused the command, which for a NOOP means it does
    /// not know it.
    Rejected(ManagesieveCompletion),
    /// The underlying command exchange failed.
    Send(ManagesieveCommandSendError),
}

impl fmt::Display for ManagesieveNoopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(completion) => write!(f, "ManageSieve NOOP failed: {completion}"),
            Self::Send(_) => f.write_str("ManageSieve NOOP failed"),
        }
    }
}

impl Error for ManagesieveNoopError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ManagesieveCommandSendError> for ManagesieveNoopError {
    fn from(err: ManagesieveCommandSendError) -> Self {
        Self::Send(err)
    }
}

/// Sends `NOOP`, asking the server to echo `tag` back when given, and
/// returns the tag the server echoed.
pub async fn managesieve_noop<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
    tag: Option<&str>,
) -> Result<Option<String>, ManagesieveNoopError> {
    let cmd = ManagesieveNoopCommand {
        tag: tag.map(ToString::to_string),
    };

    debug!("send noop");
    let response = managesieve_send(io, handle, cmd).await?;
    let response = response
        .into_result()
        .map_err(ManagesieveNoopError::Rejected)?;

    let tag = match response.completion.code {
        Some(ManagesieveResponseCode::Tag(tag)) => Some(tag),
        _ => None,
    };

    debug!("noop accepted");
    Ok(tag)
}

#[cfg(test)]
mod tests {
    use core::error::Error;

    use alloc::{string::ToString, vec::Vec};

    use io_free::{io::Io, net::NetError};

    use crate::{
        coroutine::{
            Managesieve,
            script::{HANDLE, Step::*, script},
        },
        rfc5804::noop::*,
    };

    const IO: Io<Managesieve> = Io::new();

    #[test]
    fn success_returns_no_tag() {
        let steps = [Write(b"NOOP\r\n"), Read(b"OK \"NOOP completed\"\r\n")];
        let tag = script(managesieve_noop(IO, HANDLE, None), &steps).unwrap();

        assert_eq!(tag, None);
    }

    #[test]
    fn a_tagged_noop_returns_the_tag_the_server_echoed() {
        let steps = [
            Write(b"NOOP \"STARTTLS-SYNC-42\"\r\n"),
            Read(b"OK (TAG {16}\r\nSTARTTLS-SYNC-42) \"Done\"\r\n"),
        ];
        let noop = managesieve_noop(IO, HANDLE, Some("STARTTLS-SYNC-42"));
        let tag = script(noop, &steps).unwrap();

        assert_eq!(tag.unwrap(), "STARTTLS-SYNC-42");
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let steps = [Write(b"NOOP\r\n"), Read(b"NO \"Unknown command\"\r\n")];
        let err = script(managesieve_noop(IO, HANDLE, None), &steps).unwrap_err();

        let ManagesieveNoopError::Rejected(completion) = err else {
            panic!("expected Rejected, got {err:?}");
        };

        assert_eq!(completion.to_string(), "NO Unknown command");
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"NOOP\r\n"), Read(b"")];
        let err = script(managesieve_noop(IO, HANDLE, None), &steps).unwrap_err();

        assert!(matches!(
            err,
            ManagesieveNoopError::Send(ManagesieveCommandSendError::Eof)
        ));
    }

    /// Each message of the chain says its own level, the wrapped error
    /// being reached through `source` only.
    #[test]
    fn a_failed_read_says_each_level_once() {
        let steps = [Write(b"NOOP\r\n"), Fail(NetError::TimedOut)];
        let err = script(managesieve_noop(IO, HANDLE, None), &steps).unwrap_err();

        let mut chain = Vec::new();
        let mut level: Option<&dyn Error> = Some(&err);

        while let Some(err) = level {
            chain.push(err.to_string());
            level = err.source();
        }

        assert_eq!(
            chain,
            [
                "ManageSieve NOOP failed",
                "ManageSieve command failed",
                "Network request timed out",
            ]
        );
    }
}
