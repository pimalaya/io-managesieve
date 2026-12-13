//! # Scripted net module
//!
//! [`NetScripted`], the net module of a test catalogue: each network
//! request is checked against the next [`Step`] and answered as it says,
//! as [`Scripted`](crate::scripted::Scripted) does. A request with no step
//! left panics, as a host giving up mid-command, which drops the run.

use io_free::{
    app::{self, Serve, ServeAsync},
    buffer::HostBuffers,
    pump::Answer,
};
use io_net::{Net, NetIo, NetSlot, NetYield};

use crate::scripted::{Script, Step};

/// The steps left.
#[derive(Debug, Default)]
pub struct NetScripted {
    script: Script<'static>,
}

impl NetScripted {
    /// Adds `steps` to the script.
    pub fn script(&mut self, steps: impl IntoIterator<Item = Step<'static>>) {
        self.script.extend(steps);
    }

    /// Checks every step was asked.
    pub fn done(&self) {
        self.script.done();
    }
}

impl app::Module<'_> for NetScripted {
    type Vocab = Net;
    type View = ();

    fn new((): ()) -> Self {
        Self::default()
    }
}

impl<V: NetIo> Serve<Net, V> for NetScripted {
    fn serve<B: HostBuffers>(&mut self, ask: NetYield, answer: Answer<'_, V, B>) {
        self.script.answer(ask, answer);
    }
}

impl<V: NetIo> ServeAsync<Net, V> for NetScripted {
    async fn serve<B: HostBuffers>(&mut self, ask: NetYield, answer: Answer<'_, V, B>) {
        self.script.answer(ask, answer);
    }
}

/// The module a test catalogue reads.
pub type Module<'a> = NetScripted;

/// Its slot.
pub type Slot = NetSlot;
