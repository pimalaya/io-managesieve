//! The ManageSieve side of the coroutine core: the vocabulary the
//! coroutines run over, and the capabilities they ask of any other.
//!
//! The core itself (requests, vocabularies, driver, pump, buffers,
//! layers) lives in [io-free](io_free). Every coroutine of this crate is
//! an `async fn` bounded by [`ManagesieveIo`] or [`ManagesieveSessionIo`],
//! so it runs over any vocabulary holding the requests it asks:
//! [`Managesieve`] for a host speaking ManageSieve only, or an
//! application's own vocabulary declared with
//! [`vocab!`](io_free::vocab!) and holding the network requests.
//!
//! ManageSieve has no command tags, so the coroutines ask nothing but
//! bytes, and a connection and its TLS upgrade for the session.
//! [`Managesieve`] embeds io-free's whole network group, which
//! pimalaya-stream's `NetHost::answer` answers in one arm. Each
//! vocabulary they run over compiles a copy of them, in the crate picking
//! it: a binary driving ManageSieve over [`Managesieve`] (as the blocking
//! client does) and over a vocabulary of its own keeps the session on
//! [`Managesieve`], inside a layer forwarding every request into its own
//! vocabulary.

#[cfg(test)]
pub(crate) mod script;

use io_free::{
    net::{NetConnect, NetRead, NetTlsUpgrade, NetWrite},
    vocab,
    vocab::Yields,
};

/// What every ManageSieve command asks: bytes.
pub trait ManagesieveIo: Yields<NetRead> + Yields<NetWrite> {}

impl<V: Yields<NetRead> + Yields<NetWrite>> ManagesieveIo for V {}

/// What opening a ManageSieve session asks: a command's, plus the
/// connection and its TLS upgrade.
pub trait ManagesieveSessionIo: ManagesieveIo + Yields<NetConnect> + Yields<NetTlsUpgrade> {}

impl<V: ManagesieveIo + Yields<NetConnect> + Yields<NetTlsUpgrade>> ManagesieveSessionIo for V {}

vocab! {
    Managesieve, ManagesieveYield, ManagesieveOutput {
        Net(group io_free::net_group),
    }
}
