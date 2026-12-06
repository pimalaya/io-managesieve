//! The GETSCRIPT command, downloading one stored script ([RFC 5804
//! section 2.9]).
//!
//! The script comes back as a single string, which a server of any size
//! sends as a literal, so the bytes reach the caller exactly as they
//! were stored. They stay bytes here: the specification puts a Sieve
//! script in UTF-8, and decoding it is the caller's decision rather
//! than a failure this coroutine can usefully raise.
//!
//! [RFC 5804 section 2.9]: https://www.rfc-editor.org/rfc/rfc5804#section-2.9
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
//!     rfc5804::getscript::managesieve_script_get,
//!     send::MAX_RESPONSE,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:4190").unwrap();
//!
//! let io = Io::<Managesieve>::new();
//! let coroutine = pin!(managesieve_script_get(io, Handle(0), "vacation"));
//! let buffer = ReadBuffer::new(4096, 2 * MAX_RESPONSE);
//! let mut pump = Pump::<Managesieve, _, _>::new(coroutine, buffer);
//!
//! let script = loop {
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
//! println!("{}", String::from_utf8_lossy(&script));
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

/// The GETSCRIPT command ([RFC 5804 section 2.9]).
///
/// [RFC 5804 section 2.9]: https://www.rfc-editor.org/rfc/rfc5804#section-2.9
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagesieveScriptGetCommand {
    /// The name of the script to download.
    pub name: String,
}

impl From<ManagesieveScriptGetCommand> for Vec<u8> {
    fn from(cmd: ManagesieveScriptGetCommand) -> Vec<u8> {
        let mut bytes = b"GETSCRIPT ".to_vec();

        bytes.extend(string(cmd.name.as_bytes()));
        bytes.extend_from_slice(b"\r\n");
        bytes
    }
}

/// Failure causes during the ManageSieve GETSCRIPT exchange.
#[derive(Clone, Debug)]
pub enum ManagesieveScriptGetError {
    /// The server refused the command, NONEXISTENT being the code to
    /// expect for a name that is not there.
    Rejected(ManagesieveCompletion),
    /// The server answered OK without sending the script.
    MissingScript,
    /// The underlying command exchange failed.
    Send(ManagesieveCommandSendError),
}

impl fmt::Display for ManagesieveScriptGetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(completion) => write!(f, "ManageSieve GETSCRIPT failed: {completion}"),
            Self::MissingScript => {
                f.write_str("ManageSieve GETSCRIPT failed: server returned no script")
            }
            Self::Send(_) => f.write_str("ManageSieve GETSCRIPT failed"),
        }
    }
}

impl Error for ManagesieveScriptGetError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ManagesieveCommandSendError> for ManagesieveScriptGetError {
    fn from(err: ManagesieveCommandSendError) -> Self {
        Self::Send(err)
    }
}

/// Sends `GETSCRIPT`, downloading the script called `name`, and returns
/// its bytes.
pub async fn managesieve_script_get<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
    name: &str,
) -> Result<Vec<u8>, ManagesieveScriptGetError> {
    let cmd = ManagesieveScriptGetCommand {
        name: name.to_string(),
    };

    debug!("send getscript");
    let response = managesieve_send(io, handle, cmd).await?;
    let response = response
        .into_result()
        .map_err(ManagesieveScriptGetError::Rejected)?;

    let script = response.data.first().and_then(|line| line.string(0));

    let Some(script) = script else {
        return Err(ManagesieveScriptGetError::MissingScript);
    };

    debug!("downloaded {} bytes of script", script.len());
    Ok(script.to_vec())
}

#[cfg(test)]
mod tests {
    use io_free::io::Io;

    use crate::{
        coroutine::{
            Managesieve,
            script::{HANDLE, Step::*, script},
        },
        rfc5804::{getscript::*, response::ManagesieveResponseCode},
    };

    const IO: Io<Managesieve> = Io::new();

    #[test]
    fn success_returns_the_script_bytes() {
        let steps = [
            Write(b"GETSCRIPT \"myscript\"\r\n"),
            Read(b"{54}\r\n#this is my wonderful script\r\nreject \"I reject all\";\r\n\r\nOK\r\n"),
        ];
        let script = script(managesieve_script_get(IO, HANDLE, "myscript"), &steps).unwrap();

        assert_eq!(
            script,
            b"#this is my wonderful script\r\nreject \"I reject all\";\r\n"
        );
    }

    #[test]
    fn quotes_a_name_that_needs_a_literal() {
        let steps = [
            Write(b"GETSCRIPT {9+}\r\ntwo\nlines\r\n"),
            Read(b"\"x\"\r\nOK\r\n"),
        ];
        script(managesieve_script_get(IO, HANDLE, "two\nlines"), &steps).unwrap();
    }

    #[test]
    fn missing_script_returns_missing_script_error() {
        let steps = [Write(b"GETSCRIPT \"myscript\"\r\n"), Read(b"OK\r\n")];
        let err = script(managesieve_script_get(IO, HANDLE, "myscript"), &steps).unwrap_err();

        assert!(matches!(err, ManagesieveScriptGetError::MissingScript));
    }

    #[test]
    fn rejected_returns_rejected_error() {
        let steps = [
            Write(b"GETSCRIPT \"baz\"\r\n"),
            Read(b"NO (NONEXISTENT) \"There is no script by that name\"\r\n"),
        ];
        let err = script(managesieve_script_get(IO, HANDLE, "baz"), &steps).unwrap_err();

        let ManagesieveScriptGetError::Rejected(completion) = err else {
            panic!("expected Rejected, got {err:?}");
        };

        assert_eq!(completion.code, Some(ManagesieveResponseCode::Nonexistent));
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"GETSCRIPT \"myscript\"\r\n"), Read(b"")];
        let err = script(managesieve_script_get(IO, HANDLE, "myscript"), &steps).unwrap_err();

        assert!(matches!(
            err,
            ManagesieveScriptGetError::Send(ManagesieveCommandSendError::Eof)
        ));
    }
}
