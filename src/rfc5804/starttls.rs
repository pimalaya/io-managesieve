//! The STARTTLS command, upgrading a cleartext connection ([RFC 5804
//! section 2.2]).
//!
//! The coroutine stops at the OK ending the command. The TLS handshake
//! is the caller's, and so is reading the capability response the
//! server sends once the layer is up, which is another greeting and is
//! read by [`crate::rfc5804::greeting`]. The cached capabilities are
//! discarded rather than merged: the specification says the pre-upgrade
//! list may differ, and trusting it is what STARTTLS exists to prevent.
//!
//! Bytes arriving past the OK end the exchange in an error rather than
//! reaching the caller. Nothing legitimate follows, the client is
//! forbidden from writing until the handshake completes, and a
//! coroutine handing the bytes back would be inviting a caller to
//! upgrade anyway.
//!
//! [RFC 5804 section 2.2]: https://www.rfc-editor.org/rfc/rfc5804#section-2.2
//!
//! # Example
//!
//! The stream must be connected in cleartext, the greeting read.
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
//!     rfc5804::starttls::managesieve_start_tls,
//!     send::MAX_RESPONSE,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:4190").unwrap();
//!
//! let io = Io::<Managesieve>::new();
//! let coroutine = pin!(managesieve_start_tls(io, Handle(0)));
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

/// The STARTTLS command ([RFC 5804 section 2.2]).
///
/// [RFC 5804 section 2.2]: https://www.rfc-editor.org/rfc/rfc5804#section-2.2
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ManagesieveStartTlsCommand;

impl From<ManagesieveStartTlsCommand> for Vec<u8> {
    fn from(_: ManagesieveStartTlsCommand) -> Vec<u8> {
        b"STARTTLS\r\n".to_vec()
    }
}

/// Failure causes during the ManageSieve STARTTLS exchange.
#[derive(Clone, Debug)]
pub enum ManagesieveStartTlsError {
    /// The server refused the upgrade.
    Rejected(ManagesieveCompletion),
    /// The server sent bytes past the OK.
    ///
    /// RFC 5804 section 2.2 forbids the client from writing until the
    /// handshake completes, so their presence means an attacker
    /// injected commands the server would replay inside the TLS
    /// session. The upgrade is refused rather than performed.
    Injection,
    /// The underlying command exchange failed.
    Send(ManagesieveCommandSendError),
}

impl fmt::Display for ManagesieveStartTlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(completion) => write!(f, "ManageSieve STARTTLS failed: {completion}"),
            Self::Injection => f.write_str(
                "ManageSieve STARTTLS reply carried trailing bytes: refusing the TLS upgrade",
            ),
            Self::Send(_) => f.write_str("ManageSieve STARTTLS failed"),
        }
    }
}

impl Error for ManagesieveStartTlsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ManagesieveCommandSendError> for ManagesieveStartTlsError {
    fn from(err: ManagesieveCommandSendError) -> Self {
        Self::Send(err)
    }
}

/// Sends `STARTTLS` and reads its OK, failing with
/// [`ManagesieveStartTlsError::Injection`] when the host holds bytes
/// past it.
///
/// The lines read before the command is written answer nothing and are
/// skipped, so no OK read early lets the upgrade begin. On success the
/// caller upgrades the stream, then reads the capabilities again with
/// [`managesieve_greeting_get`].
///
/// [`managesieve_greeting_get`]: crate::rfc5804::greeting::managesieve_greeting_get
pub async fn managesieve_start_tls<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
) -> Result<(), ManagesieveStartTlsError> {
    debug!("send starttls");
    let response = managesieve_send(io, handle, ManagesieveStartTlsCommand).await?;

    if managesieve_unread(io, handle).await > 0 {
        return Err(ManagesieveStartTlsError::Injection);
    }

    response
        .into_result()
        .map_err(ManagesieveStartTlsError::Rejected)?;

    debug!("starttls accepted, ready to upgrade");
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use io_free::io::Io;

    use crate::{
        coroutine::{
            Managesieve,
            script::{HANDLE, Step::*, run, script},
        },
        rfc5804::starttls::*,
    };

    const IO: Io<Managesieve> = Io::new();

    #[test]
    fn success_returns_ok() {
        let steps = [Write(b"STARTTLS\r\n"), Read(b"OK\r\n")];
        script(managesieve_start_tls(IO, HANDLE), &steps).unwrap();
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let steps = [
            Write(b"STARTTLS\r\n"),
            Read(b"NO \"TLS not available\"\r\n"),
        ];
        let err = script(managesieve_start_tls(IO, HANDLE), &steps).unwrap_err();

        let ManagesieveStartTlsError::Rejected(completion) = err else {
            panic!("expected Rejected, got {err:?}");
        };

        assert_eq!(completion.to_string(), "NO TLS not available");
    }

    /// The injected command rides in the same segment as the OK, so the
    /// server would replay it inside the TLS session: it stays unread.
    #[test]
    fn trailing_bytes_refuse_the_upgrade() {
        let steps = [Write(b"STARTTLS\r\n"), Read(b"OK\r\nNOOP\r\n")];
        let run = run(managesieve_start_tls(IO, HANDLE), &steps);

        assert!(matches!(
            run.output,
            Err(ManagesieveStartTlsError::Injection)
        ));
        assert_eq!(run.unread, b"NOOP\r\n");
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"STARTTLS\r\n"), Read(b"")];
        let err = script(managesieve_start_tls(IO, HANDLE), &steps).unwrap_err();

        assert!(matches!(
            err,
            ManagesieveStartTlsError::Send(ManagesieveCommandSendError::Eof)
        ));
    }

    /// An OK read before the command was written cannot be its answer:
    /// the refusal sent after it is.
    #[test]
    fn an_ok_read_before_its_command_is_not_its_answer() {
        let steps = [
            Read(b"OK\r\nOK \"stale\"\r\n"),
            Write(b"STARTTLS\r\n"),
            Read(b"NO \"TLS not available\"\r\n"),
        ];
        let exchange = async {
            managesieve_response_read(IO, HANDLE).await.unwrap();
            managesieve_start_tls(IO, HANDLE).await
        };
        let err = script(exchange, &steps).unwrap_err();

        assert!(matches!(err, ManagesieveStartTlsError::Rejected(_)));
    }
}
