//! The PUTSCRIPT command, uploading one script ([RFC 5804 section
//! 2.6]).
//!
//! The server compiles what it is given, so a NO here is a Sieve
//! syntax error rather than a transport failure, and its text names the
//! line at fault. An OK may still carry the WARNINGS code, which is a
//! script that compiled and is probably not what its author meant; the
//! coroutine returns that text so a caller can show it.
//!
//! Uploading replaces a script of the same name, and replacing the
//! active script changes what runs on incoming mail without any
//! SETACTIVE. Quotas are the server's, so a large script is worth a
//! [`crate::rfc5804::havespace`] first.
//!
//! [RFC 5804 section 2.6]: https://www.rfc-editor.org/rfc/rfc5804#section-2.6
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
//!     rfc5804::putscript::managesieve_script_put,
//!     send::MAX_RESPONSE,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:4190").unwrap();
//!
//! let io = Io::<Managesieve>::new();
//! let script = b"require [\"fileinto\"];\n";
//! let put = managesieve_script_put(io, Handle(0), "main", script);
//! let coroutine = pin!(put);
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
    coroutine::ManagesieveIo,
    rfc5804::response::ManagesieveCompletion,
    send::*,
    utils::{literal, string},
};

/// The PUTSCRIPT command ([RFC 5804 section 2.6]).
///
/// [RFC 5804 section 2.6]: https://www.rfc-editor.org/rfc/rfc5804#section-2.6
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagesieveScriptPutCommand {
    /// The name to store the script under.
    pub name: String,
    /// The script source, byte for byte.
    pub script: Vec<u8>,
}

impl From<ManagesieveScriptPutCommand> for Vec<u8> {
    fn from(cmd: ManagesieveScriptPutCommand) -> Vec<u8> {
        let mut bytes = b"PUTSCRIPT ".to_vec();

        bytes.extend(string(cmd.name.as_bytes()));
        bytes.push(b' ');
        bytes.extend(literal(&cmd.script));
        bytes.extend_from_slice(b"\r\n");
        bytes
    }
}

/// Failure causes during the ManageSieve PUTSCRIPT exchange.
#[derive(Clone, Debug)]
pub enum ManagesieveScriptPutError {
    /// The server refused the script, whether for a syntax error or a
    /// quota.
    Rejected(ManagesieveCompletion),
    /// The underlying command exchange failed.
    Send(ManagesieveCommandSendError),
}

impl fmt::Display for ManagesieveScriptPutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(completion) => write!(f, "ManageSieve PUTSCRIPT failed: {completion}"),
            Self::Send(_) => f.write_str("ManageSieve PUTSCRIPT failed"),
        }
    }
}

impl Error for ManagesieveScriptPutError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ManagesieveCommandSendError> for ManagesieveScriptPutError {
    fn from(err: ManagesieveCommandSendError) -> Self {
        Self::Send(err)
    }
}

/// Sends `PUTSCRIPT`, storing `script` under `name`, and returns the
/// warning text the server attached to the accepted script, if any.
pub async fn managesieve_script_put<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
    name: &str,
    script: &[u8],
) -> Result<Option<String>, ManagesieveScriptPutError> {
    let cmd = ManagesieveScriptPutCommand {
        name: name.to_string(),
        script: script.to_vec(),
    };

    debug!("send putscript");
    let response = managesieve_send(io, handle, cmd).await?;
    let response = response
        .into_result()
        .map_err(ManagesieveScriptPutError::Rejected)?;

    debug!("script stored");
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
        rfc5804::putscript::*,
    };

    const IO: Io<Managesieve> = Io::new();

    #[test]
    fn success_returns_no_warning() {
        let steps = [
            Write(b"PUTSCRIPT \"main\" {22+}\r\nrequire [\"fileinto\"];\n\r\n"),
            Read(b"OK\r\n"),
        ];
        let put = managesieve_script_put(IO, HANDLE, "main", b"require [\"fileinto\"];\n");

        assert_eq!(script(put, &steps).unwrap(), None);
    }

    #[test]
    fn success_with_warnings_returns_their_text() {
        let steps = [
            Write(b"PUTSCRIPT \"main\" {16+}\r\nredirect \"a@b\";\n\r\n"),
            Read(b"OK (WARNINGS) \"line 8: redirect limit is 2\"\r\n"),
        ];
        let put = managesieve_script_put(IO, HANDLE, "main", b"redirect \"a@b\";\n");
        let warnings = script(put, &steps).unwrap();

        assert_eq!(warnings.unwrap(), "line 8: redirect limit is 2");
    }

    #[test]
    fn a_syntax_error_returns_rejected_error() {
        let steps = [
            Write(b"PUTSCRIPT \"foo\" {20+}\r\nInvalidSieveCommand\n\r\n"),
            Read(b"NO \"line 2: Syntax error\"\r\n"),
        ];
        let put = managesieve_script_put(IO, HANDLE, "foo", b"InvalidSieveCommand\n");
        let err = script(put, &steps).unwrap_err();

        let ManagesieveScriptPutError::Rejected(completion) = err else {
            panic!("expected Rejected, got {err:?}");
        };

        assert_eq!(completion.to_string(), "NO line 2: Syntax error");
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"PUTSCRIPT \"main\" {0+}\r\n\r\n"), Read(b"")];
        let err = script(managesieve_script_put(IO, HANDLE, "main", b""), &steps).unwrap_err();

        assert!(matches!(
            err,
            ManagesieveScriptPutError::Send(ManagesieveCommandSendError::Eof)
        ));
    }
}
