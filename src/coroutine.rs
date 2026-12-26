//! # ManageSieve coroutines
//!
//! The ManageSieve side of the coroutine core: the vocabulary the
//! coroutines run over, and the capabilities they ask of any other.
//!
//! The core itself (vocabularies, driver, pump, buffers, layers) lives in
//! [io-free](io_free), the requests in [io-net](io_net) and
//! [io-random](io_random). Every coroutine of this crate is an `async fn`
//! bounded by [`ManagesieveIo`], [`ManagesieveAuthenticateIo`] or
//! [`ManagesieveSessionIo`], so it runs over any vocabulary holding the
//! requests it asks: an application's catalogue declared with `app!`, as
//! the extension traits of [`client`](crate::client) run them, or
//! [`Managesieve`] for a host pumping the coroutines by hand.
//!
//! ManageSieve has no command tags, so the coroutines ask bytes, a
//! connection and its TLS upgrade for the session, and random bytes for
//! a SCRAM client nonce left empty. [`Managesieve`] embeds io-net's whole
//! network group and io-random's [`RandomBytes`].

use io_free::{vocab, vocab::Yields};
use io_net::{NetRead, NetWrite, connect::NetConnect, net_group, tls::NetTlsUpgrade};
use io_random::{RandomBytes, RandomIo};

/// What every ManageSieve command asks: bytes.
pub trait ManagesieveIo: Yields<NetRead> + Yields<NetWrite> {}

impl<V: Yields<NetRead> + Yields<NetWrite>> ManagesieveIo for V {}

/// What authenticating asks: a command's, plus random bytes for a SCRAM
/// client nonce left empty, whatever the features.
pub trait ManagesieveAuthenticateIo: ManagesieveIo + RandomIo {}

impl<V: ManagesieveIo + RandomIo> ManagesieveAuthenticateIo for V {}

/// What opening a ManageSieve session asks: authenticating's, plus the
/// connection and its TLS upgrade.
pub trait ManagesieveSessionIo:
    ManagesieveAuthenticateIo + Yields<NetConnect> + Yields<NetTlsUpgrade>
{
}

impl<V> ManagesieveSessionIo for V where
    V: ManagesieveAuthenticateIo + Yields<NetConnect> + Yields<NetTlsUpgrade>
{
}

vocab! {
    Managesieve, ManagesieveYield, ManagesieveOutput {
        Net(group net_group),
        Random(RandomBytes),
    }
}
