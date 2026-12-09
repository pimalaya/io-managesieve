//! # ManageSieve coroutines
//!
//! The ManageSieve side of the coroutine core: the vocabulary the
//! coroutines run over, and the capabilities they ask of any other.
//!
//! The core itself (requests, vocabularies, driver, pump, buffers,
//! layers) lives in [io-free](io_free). Every coroutine of this crate is
//! an `async fn` bounded by [`ManagesieveIo`] or [`ManagesieveSessionIo`],
//! so it runs over any vocabulary holding the requests it asks: an
//! application's catalogue declared with `app!`, as the extension traits
//! of [`client`](crate::client) run them, or [`Managesieve`] for a host
//! pumping the coroutines by hand.
//!
//! ManageSieve has no command tags, so the coroutines ask nothing but
//! bytes, and a connection and its TLS upgrade for the session.
//! [`Managesieve`] embeds io-free's whole network group.

use io_free::{
    net::{NetRead, NetWrite, connect::NetConnect, tls::NetTlsUpgrade},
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
