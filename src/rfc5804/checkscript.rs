//! The CHECKSCRIPT command, compiling a script without storing it
//! ([RFC 5804 section 2.12]).
//!
//! Everything PUTSCRIPT reports about validity, minus the storage: a NO
//! names the line at fault, an OK may carry WARNINGS, and the server is
//! explicitly forbidden from weighing the script against a quota. The
//! command needs the VERSION capability; a server predating RFC 5804
//! answers NO.
//!
//! [RFC 5804 section 2.12]: https://www.rfc-editor.org/rfc/rfc5804#section-2.12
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
//!     rfc5804::checkscript::managesieve_script_check,
//!     send::MAX_RESPONSE,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:4190").unwrap();
//!
//! let io = Io::<Managesieve>::new();
//! let script = b"require [\"fileinto\"];\n";
//! let coroutine = pin!(managesieve_script_check(io, Handle(0), script));
//! let buffer = ReadBuffer::new(4096, 2 * MAX_RESPONSE);
//! let mut pump = Pump::<Managesieve, _, _>::new(coroutine, buffer);
//!
//! let warnings = loop {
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
//! println!("{warnings:?}");
//! ```

use core::{error::Error, fmt};

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use io_free::{io::Io, net::Handle};
use log::debug;

use crate::{
    coroutine::ManagesieveIo, rfc5804::response::ManagesieveCompletion, send::*, utils::literal,
};

/// The CHECKSCRIPT command ([RFC 5804 section 2.12]).
///
/// [RFC 5804 section 2.12]: https://www.rfc-editor.org/rfc/rfc5804#section-2.12
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagesieveScriptCheckCommand {
    /// The script source, byte for byte.
    pub script: Vec<u8>,
}

impl From<ManagesieveScriptCheckCommand> for Vec<u8> {
    fn from(cmd: ManagesieveScriptCheckCommand) -> Vec<u8> {
        let mut bytes = b"CHECKSCRIPT ".to_vec();

        bytes.extend(literal(&cmd.script));
        bytes.extend_from_slice(b"\r\n");
        bytes
    }
}

/// Failure causes during the ManageSieve CHECKSCRIPT exchange.
#[derive(Clone, Debug)]
pub enum ManagesieveScriptCheckError {
    /// The server refused the script, or does not know the command.
    Rejected(ManagesieveCompletion),
    /// The underlying command exchange failed.
    Send(ManagesieveCommandSendError),
}

impl fmt::Display for ManagesieveScriptCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(completion) => write!(f, "ManageSieve CHECKSCRIPT failed: {completion}"),
            Self::Send(_) => f.write_str("ManageSieve CHECKSCRIPT failed"),
        }
    }
}

impl Error for ManagesieveScriptCheckError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ManagesieveCommandSendError> for ManagesieveScriptCheckError {
    fn from(err: ManagesieveCommandSendError) -> Self {
        Self::Send(err)
    }
}

/// Sends `CHECKSCRIPT`, compiling `script` without storing it, and
/// returns the warning text the server attached to a valid script, if
/// any.
pub async fn managesieve_script_check<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
    script: &[u8],
) -> Result<Option<String>, ManagesieveScriptCheckError> {
    let cmd = ManagesieveScriptCheckCommand {
        script: script.to_vec(),
    };

    debug!("send checkscript");
    let response = managesieve_send(io, handle, cmd).await?;
    let response = response
        .into_result()
        .map_err(ManagesieveScriptCheckError::Rejected)?;

    debug!("script compiles");
    Ok(response.completion.warnings().map(str::to_string))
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
        rfc5804::checkscript::*,
    };

    const IO: Io<Managesieve> = Io::new();

    #[test]
    fn success_returns_no_warning() {
        let steps = [
            Write(b"CHECKSCRIPT {9+}\r\n#comment\n\r\n"),
            Read(b"OK\r\n"),
        ];
        let check = managesieve_script_check(IO, HANDLE, b"#comment\n");

        assert_eq!(script(check, &steps).unwrap(), None);
    }

    #[test]
    fn success_with_warnings_returns_their_text() {
        let steps = [
            Write(b"CHECKSCRIPT {9+}\r\n#comment\n\r\n"),
            Read(b"OK (WARNINGS) \"line 1: nothing happens\"\r\n"),
        ];
        let check = managesieve_script_check(IO, HANDLE, b"#comment\n");

        assert_eq!(
            script(check, &steps).unwrap().unwrap(),
            "line 1: nothing happens"
        );
    }

    #[test]
    fn a_syntax_error_returns_rejected_error() {
        let steps = [
            Write(b"CHECKSCRIPT {20+}\r\nInvalidSieveCommand\n\r\n"),
            Read(b"NO \"line 2: Syntax error\"\r\n"),
        ];
        let check = managesieve_script_check(IO, HANDLE, b"InvalidSieveCommand\n");
        let err = script(check, &steps).unwrap_err();

        let ManagesieveScriptCheckError::Rejected(completion) = err else {
            panic!("expected Rejected, got {err:?}");
        };

        assert_eq!(completion.to_string(), "NO line 2: Syntax error");
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"CHECKSCRIPT {0+}\r\n\r\n"), Read(b"")];
        let err = script(managesieve_script_check(IO, HANDLE, b""), &steps).unwrap_err();

        assert!(matches!(
            err,
            ManagesieveScriptCheckError::Send(ManagesieveCommandSendError::Eof)
        ));
    }
}
