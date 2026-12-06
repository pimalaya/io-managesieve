//! Server capabilities: the set a server advertises, and the
//! CAPABILITY command asking for it again.
//!
//! Capabilities arrive unprompted three times ([RFC 5804 section 1.7]):
//! on connection, after a successful STARTTLS, and after an
//! authentication exchange that negotiated a security layer. They stay
//! static between those points, so a caller keeps the last set it saw
//! and only issues [`managesieve_capability_get`] when it wants a fresh
//! one, typically after authenticating, since OWNER and LANGUAGE are
//! per-user and MAXREDIRECTS may be too.
//!
//! A capability this crate does not model keeps its name and its value:
//! the specification asks clients to ignore what they do not
//! understand, not to refuse it, and the registry grows without this
//! crate.
//!
//! [RFC 5804 section 1.7]: https://www.rfc-editor.org/rfc/rfc5804#section-1.7
//!
//! # Example
//!
//! The stream must be ready: connected, TLS negotiated and the greeting
//! read.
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
//!     rfc5804::capability::managesieve_capability_get,
//!     send::MAX_RESPONSE,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:4190").unwrap();
//!
//! let io = Io::<Managesieve>::new();
//! let coroutine = pin!(managesieve_capability_get(io, Handle(0)));
//! let buffer = ReadBuffer::new(4096, 2 * MAX_RESPONSE);
//! let mut pump = Pump::<Managesieve, _, _>::new(coroutine, buffer);
//!
//! let capabilities = loop {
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
//! println!("{:?}", capabilities.sasl());
//! ```

use core::{error::Error, fmt};

use alloc::{string::String, vec::Vec};

use io_free::{io::Io, net::Handle};
use log::debug;

use crate::{
    coroutine::ManagesieveIo,
    rfc5804::response::{ManagesieveCompletion, ManagesieveDataLine},
    send::*,
};

/// One capability line, a name and the value it may carry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagesieveCapability {
    /// The capability name, as the server spelled it.
    ///
    /// Names are case-insensitive, so a server is free to answer
    /// `IMPlemENTATION`; compare through
    /// [`ManagesieveCapabilities::has`] rather than on this field.
    pub name: String,
    /// The value, for the capabilities carrying one.
    pub value: Option<String>,
}

impl fmt::Display for ManagesieveCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.value {
            Some(value) => write!(f, "{} {value}", self.name),
            None => f.write_str(&self.name),
        }
    }
}

/// The capability set a server advertises.
///
/// The accessors below cover the capabilities [RFC 5804 section 1.7]
/// defines; anything else is reached through [`Self::value`] and
/// [`Self::has`], which is also how a capability registered after this
/// crate stays usable.
///
/// [RFC 5804 section 1.7]: https://www.rfc-editor.org/rfc/rfc5804#section-1.7
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ManagesieveCapabilities {
    /// The capability lines, in the order the server sent them.
    pub capabilities: Vec<ManagesieveCapability>,
}

impl ManagesieveCapabilities {
    /// Reads a capability set out of the data lines of a response.
    ///
    /// A line the grammar does not fit is skipped rather than refused,
    /// since a client is asked to ignore what it does not understand
    /// and a malformed line is no reason to lose the rest of the set.
    pub fn parse(data: &[ManagesieveDataLine]) -> Self {
        let capabilities = data
            .iter()
            .filter_map(|line| {
                let name = String::from_utf8_lossy(line.string(0)?).into_owned();
                let value = line
                    .string(1)
                    .map(|value| String::from_utf8_lossy(value).into_owned());

                Some(ManagesieveCapability { name, value })
            })
            .collect();

        Self { capabilities }
    }

    /// The value of `name`, compared case-insensitively.
    ///
    /// Answers [`None`] both for a capability the server did not send
    /// and for one it sent without a value, which is what a valueless
    /// capability such as STARTTLS means; use [`Self::has`] to tell the
    /// two apart.
    pub fn value(&self, name: &str) -> Option<&str> {
        self.capabilities
            .iter()
            .find(|capability| capability.name.eq_ignore_ascii_case(name))
            .and_then(|capability| capability.value.as_deref())
    }

    /// Whether `name` was advertised, compared case-insensitively.
    pub fn has(&self, name: &str) -> bool {
        self.capabilities
            .iter()
            .any(|capability| capability.name.eq_ignore_ascii_case(name))
    }

    /// IMPLEMENTATION: the server name and version.
    pub fn implementation(&self) -> Option<&str> {
        self.value("IMPLEMENTATION")
    }

    /// VERSION: the protocol version, `1.0` for a server conforming to
    /// RFC 5804.
    ///
    /// Its absence means the server predates the specification, and
    /// with it the RENAMESCRIPT, CHECKSCRIPT and NOOP commands.
    pub fn version(&self) -> Option<&str> {
        self.value("VERSION")
    }

    /// SIEVE: the Sieve extensions the interpreter accepts in a
    /// `require` statement.
    pub fn sieve(&self) -> Vec<&str> {
        self.list("SIEVE")
    }

    /// SASL: the authentication mechanisms the server offers.
    ///
    /// An empty list on a cleartext connection means the server wants
    /// STARTTLS first, after which it advertises a real one.
    pub fn sasl(&self) -> Vec<&str> {
        self.list("SASL")
    }

    /// NOTIFY: the URI schemes the `enotify` Sieve extension can reach.
    pub fn notify(&self) -> Vec<&str> {
        self.list("NOTIFY")
    }

    /// STARTTLS: whether the server offers a TLS upgrade.
    ///
    /// A server drops the capability once TLS or authentication is in
    /// place, so a set read after either says nothing about what the
    /// server can do.
    pub fn starttls(&self) -> bool {
        self.has("STARTTLS")
    }

    /// UNAUTHENTICATE: whether the server can return to the
    /// non-authenticated state.
    pub fn unauthenticate(&self) -> bool {
        self.has("UNAUTHENTICATE")
    }

    /// MAXREDIRECTS: how many `redirect` actions one evaluation may
    /// perform.
    pub fn max_redirects(&self) -> Option<u32> {
        self.value("MAXREDIRECTS")?.parse().ok()
    }

    /// LANGUAGE: the language the human-readable texts come in.
    ///
    /// Its absence means `i-default`, and it may change once a user is
    /// authenticated.
    pub fn language(&self) -> Option<&str> {
        self.value("LANGUAGE")
    }

    /// OWNER: the canonical name of the authenticated user.
    ///
    /// Only sent once authentication succeeded, so it is also how a
    /// caller reads back the identity the server settled on.
    pub fn owner(&self) -> Option<&str> {
        self.value("OWNER")
    }

    /// Splits the value of `name` on spaces, for the capabilities
    /// carrying a list.
    fn list(&self, name: &str) -> Vec<&str> {
        self.value(name)
            .map(|value| value.split_whitespace().collect())
            .unwrap_or_default()
    }
}

impl fmt::Display for ManagesieveCapabilities {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, capability) in self.capabilities.iter().enumerate() {
            if index > 0 {
                f.write_str("\n")?;
            }

            write!(f, "{capability}")?;
        }

        Ok(())
    }
}

/// The CAPABILITY command ([RFC 5804 section 2.4]).
///
/// [RFC 5804 section 2.4]: https://www.rfc-editor.org/rfc/rfc5804#section-2.4
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ManagesieveCapabilityGetCommand;

impl From<ManagesieveCapabilityGetCommand> for Vec<u8> {
    fn from(_: ManagesieveCapabilityGetCommand) -> Vec<u8> {
        b"CAPABILITY\r\n".to_vec()
    }
}

/// Failure causes during the ManageSieve CAPABILITY exchange.
#[derive(Clone, Debug)]
pub enum ManagesieveCapabilityGetError {
    /// The server refused the command.
    Rejected(ManagesieveCompletion),
    /// The underlying command exchange failed.
    Send(ManagesieveCommandSendError),
}

impl fmt::Display for ManagesieveCapabilityGetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(completion) => write!(f, "ManageSieve CAPABILITY failed: {completion}"),
            Self::Send(_) => f.write_str("ManageSieve CAPABILITY failed"),
        }
    }
}

impl Error for ManagesieveCapabilityGetError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ManagesieveCommandSendError> for ManagesieveCapabilityGetError {
    fn from(err: ManagesieveCommandSendError) -> Self {
        Self::Send(err)
    }
}

/// Sends `CAPABILITY` and returns the capabilities the server lists.
pub async fn managesieve_capability_get<V: ManagesieveIo>(
    io: Io<V>,
    handle: Handle,
) -> Result<ManagesieveCapabilities, ManagesieveCapabilityGetError> {
    debug!("send capability");
    let response = managesieve_send(io, handle, ManagesieveCapabilityGetCommand).await?;

    let response = response
        .into_result()
        .map_err(ManagesieveCapabilityGetError::Rejected)?;

    let capabilities = ManagesieveCapabilities::parse(&response.data);
    debug!("capabilities read");

    Ok(capabilities)
}

#[cfg(test)]
mod tests {
    use alloc::{string::ToString, vec};

    use io_free::io::Io;

    use crate::{
        coroutine::{
            Managesieve,
            script::{HANDLE, Step::*, script},
        },
        rfc5804::{
            capability::*,
            response::{ManagesieveDataLine, ManagesieveResponse, ManagesieveToken},
        },
        send::ManagesieveCommandSendError,
    };

    const IO: Io<Managesieve> = Io::new();

    #[test]
    fn reads_every_capability_the_specification_defines() {
        let buf = b"\"IMPlemENTATION\" \"Example1 ManageSieved v001\"\r\n\
                    \"SASl\" \"PLAIN SCRAM-SHA-1\"\r\n\
                    \"SIeVE\" \"fileinto vacation\"\r\n\
                    \"StaRTTLS\"\r\n\
                    \"NOTIFY\" \"xmpp mailto\"\r\n\
                    \"MAXREdIRECTS\" \"5\"\r\n\
                    \"LANGUAGE\" \"ru\"\r\n\
                    \"OWNER\" \"alexey@example.com\"\r\n\
                    \"UNAUTHENTICATE\"\r\n\
                    \"VERSION\" \"1.0\"\r\n\
                    OK\r\n";

        let (response, _) = ManagesieveResponse::parse(buf).unwrap().unwrap();
        let capabilities = ManagesieveCapabilities::parse(&response.data);

        assert_eq!(
            capabilities.implementation().unwrap(),
            "Example1 ManageSieved v001"
        );
        assert_eq!(capabilities.version().unwrap(), "1.0");
        assert_eq!(capabilities.sasl(), vec!["PLAIN", "SCRAM-SHA-1"]);
        assert_eq!(capabilities.sieve(), vec!["fileinto", "vacation"]);
        assert_eq!(capabilities.notify(), vec!["xmpp", "mailto"]);
        assert_eq!(capabilities.max_redirects(), Some(5));
        assert_eq!(capabilities.language().unwrap(), "ru");
        assert_eq!(capabilities.owner().unwrap(), "alexey@example.com");
        assert!(capabilities.starttls());
        assert!(capabilities.unauthenticate());
    }

    #[test]
    fn answers_nothing_for_what_the_server_left_out() {
        let capabilities = ManagesieveCapabilities::default();

        assert!(capabilities.implementation().is_none());
        assert!(capabilities.version().is_none());
        assert!(capabilities.language().is_none());
        assert!(capabilities.owner().is_none());
        assert!(capabilities.max_redirects().is_none());
        assert!(capabilities.sasl().is_empty());
        assert!(capabilities.sieve().is_empty());
        assert!(capabilities.notify().is_empty());
        assert!(!capabilities.starttls());
        assert!(!capabilities.unauthenticate());
        assert!(!capabilities.has("SIEVE"));
    }

    #[test]
    fn skips_a_line_opening_on_something_other_than_a_name() {
        let data = vec![
            ManagesieveDataLine {
                tokens: vec![ManagesieveToken::Atom(String::from("ACTIVE"))],
            },
            ManagesieveDataLine {
                tokens: vec![
                    ManagesieveToken::String(b"SIEVE".to_vec()),
                    ManagesieveToken::String(b"fileinto".to_vec()),
                ],
            },
        ];

        let capabilities = ManagesieveCapabilities::parse(&data);

        assert_eq!(capabilities.to_string(), "SIEVE fileinto");
        assert!(capabilities.max_redirects().is_none());
    }

    #[test]
    fn ignores_a_maxredirects_that_is_not_a_number() {
        let buf = b"\"MAXREDIRECTS\" \"many\"\r\nOK\r\n";
        let (response, _) = ManagesieveResponse::parse(buf).unwrap().unwrap();
        let capabilities = ManagesieveCapabilities::parse(&response.data);

        assert!(capabilities.max_redirects().is_none());
    }

    #[test]
    fn success_returns_the_capabilities() {
        let steps = [
            Write(b"CAPABILITY\r\n"),
            Read(b"\"SIEVE\" \"fileinto\"\r\nOK\r\n"),
        ];
        let capabilities = script(managesieve_capability_get(IO, HANDLE), &steps).unwrap();

        assert_eq!(capabilities.sieve(), vec!["fileinto"]);
    }

    #[test]
    fn rejection_returns_rejected_error() {
        let steps = [Write(b"CAPABILITY\r\n"), Read(b"NO \"not now\"\r\n")];
        let err = script(managesieve_capability_get(IO, HANDLE), &steps).unwrap_err();

        let ManagesieveCapabilityGetError::Rejected(completion) = err else {
            panic!("expected Rejected, got {err:?}");
        };
        assert_eq!(completion.to_string(), "NO not now");
    }

    #[test]
    fn eof_returns_eof_error() {
        let steps = [Write(b"CAPABILITY\r\n"), Read(b"")];
        let err = script(managesieve_capability_get(IO, HANDLE), &steps).unwrap_err();

        assert!(matches!(
            err,
            ManagesieveCapabilityGetError::Send(ManagesieveCommandSendError::Eof)
        ));
    }
}
