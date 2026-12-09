//! # Scripted hosts
//!
//! Hosts for tests: each request the coroutine asks must be the next step
//! of the script, writes checked byte for byte, reads answered with canned
//! bytes. [`Scripted`] pumps one coroutine after the other by hand over
//! [`Managesieve`]; [`net`] and [`random`] are the modules of a test
//! catalogue, the first checking the same steps.
//!
//! A canned read larger than the free space of the buffer is handed over
//! in as many reads as it takes, the rest answering the next reads.

#![allow(dead_code)]

pub mod net;
pub mod random;

use core::{future::Future, pin::pin};

use std::collections::VecDeque;

use io_free::{
    buffer::{HostBuffers, ReadBuffer},
    net::{
        Handle, NetClose, NetError, NetIo, NetRead, NetWrite, NetYield,
        connect::{NetConnect, NetConnectTo, NetEndpoint, NetProfile},
        tls::NetTlsUpgrade,
    },
    pump::{Answer, Pump, PumpState},
    vocab::Yields,
};
use io_managesieve::coroutine::{Managesieve, ManagesieveOutput, ManagesieveYield};

/// The handle every scripted connection gets.
pub const HANDLE: Handle = Handle(0);

/// One request the coroutine must ask, and how the host answers it.
#[derive(Clone, Debug)]
pub enum Step<'a> {
    /// The coroutine writes exactly these bytes in one request.
    Write(&'a [u8]),
    /// The coroutine reads; the host hands these bytes, none meaning
    /// EOF.
    Read(&'a [u8]),
    /// The coroutine reads, every time from now on; the host hands these
    /// bytes each time. Ends the script.
    ReadForever(&'a [u8]),
    /// The coroutine connects to this endpoint with the default profile;
    /// the host replies with [`HANDLE`].
    Connect(NetEndpoint),
    /// The coroutine connects to this endpoint with this profile; the
    /// host replies with [`HANDLE`].
    ConnectWith(NetEndpoint, NetProfile),
    /// The coroutine upgrades its stream to TLS, naming this certificate
    /// host and offering these ALPN protocols.
    TlsUpgrade(&'a str, &'a [&'a str]),
    /// The coroutine closes this stream.
    Close(Handle),
    /// The coroutine asks a read, a write, a connect or an upgrade; the
    /// host fails it with this error.
    Fail(NetError),
}

/// What a scripted run gave.
#[derive(Debug)]
pub struct Run<T> {
    /// The output of the coroutine.
    pub output: T,
    /// The bytes read and left unread.
    pub unread: Vec<u8>,
}

/// Runs `coroutine` against `steps`, then checks every step was asked.
pub fn script<F: Future>(coroutine: F, steps: &[Step<'_>]) -> F::Output {
    run(coroutine, steps).output
}

/// Runs `coroutine` against `steps`, then checks every step was asked,
/// telling the bytes left unread.
pub fn run<F: Future>(coroutine: F, steps: &[Step<'_>]) -> Run<F::Output> {
    let mut scripted = Scripted::new(steps);
    let output = scripted.pump(coroutine);
    let unread = scripted.finish();

    Run { output, unread }
}

/// The steps left, answering each network request in turn.
#[derive(Debug, Default)]
pub struct Script<'a> {
    steps: VecDeque<Step<'a>>,
    carry: Option<&'a [u8]>,
    forever: Option<&'a [u8]>,
}

impl<'a> Script<'a> {
    /// A script answering `steps` in order.
    pub fn new(steps: &[Step<'a>]) -> Self {
        Self {
            steps: steps.iter().cloned().collect(),
            carry: None,
            forever: None,
        }
    }

    /// Adds `steps` to the script.
    pub fn extend(&mut self, steps: impl IntoIterator<Item = Step<'a>>) {
        self.steps.extend(steps);
    }

    /// Checks every step was asked; a script ending on
    /// [`Step::ReadForever`] is asked whole by definition.
    pub fn done(&self) {
        if self.forever.is_none() {
            let carried = self.carry.map_or(0, <[u8]>::len);
            assert_eq!(0, carried, "canned bytes never read");
            assert!(self.steps.is_empty(), "steps never asked: {:?}", self.steps);
        }
    }

    /// Answers `ask` with the next step, panicking when it does not match
    /// or none is left.
    pub fn answer<V: NetIo, B: HostBuffers>(
        &mut self,
        ask: NetYield,
        mut answer: Answer<'_, V, B>,
    ) {
        let step = self
            .carry
            .take()
            .map(Step::Read)
            .or_else(|| self.forever.map(Step::ReadForever))
            .or_else(|| self.steps.pop_front());

        let Some(step) = step else {
            panic!("no step left for {}", describe(&ask));
        };

        match (ask, step) {
            (NetYield::Write(_), Step::Fail(err)) => answer.fail::<NetWrite>(err),
            (NetYield::Read(_), Step::Fail(err)) => answer.fail::<NetRead>(err),
            (NetYield::Connect(_), Step::Fail(err)) => answer.fail::<NetConnect>(err),
            (NetYield::TlsUpgrade(_), Step::Fail(err)) => answer.fail::<NetTlsUpgrade>(err),
            (NetYield::Write(params), Step::Write(expected)) => {
                assert_eq!(show(&params.bytes), show(expected), "unexpected write");
                answer.reply(<V as Yields<NetWrite>>::reply(Ok(())));
            }
            (NetYield::Read(params), Step::Read(bytes)) => {
                let handle = params.handle;
                let spare = answer.spare(handle).expect("read buffer full");
                let n = bytes.len().min(spare.len());
                spare[..n].copy_from_slice(&bytes[..n]);

                if n < bytes.len() {
                    self.carry = Some(&bytes[n..]);
                }

                answer.filled(handle, n);
            }
            (NetYield::Read(params), Step::ReadForever(bytes)) => {
                self.forever = Some(bytes);

                let handle = params.handle;
                let spare = answer.spare(handle).expect("read buffer full");
                let n = bytes.len().min(spare.len());
                spare[..n].copy_from_slice(&bytes[..n]);
                answer.filled(handle, n);
            }
            (
                NetYield::Connect(NetConnectTo { endpoint, profile }),
                Step::ConnectWith(expected, expected_profile),
            ) => {
                assert_eq!(endpoint, expected, "unexpected endpoint");
                assert_eq!(profile, expected_profile, "unexpected profile");
                answer.reply(<V as Yields<NetConnect>>::reply(Ok(HANDLE)));
            }
            (NetYield::Connect(NetConnectTo { endpoint, profile }), Step::Connect(expected)) => {
                assert_eq!(profile, NetProfile::default(), "unexpected profile");
                assert_eq!(endpoint, expected, "unexpected endpoint");
                answer.reply(<V as Yields<NetConnect>>::reply(Ok(HANDLE)));
            }
            (NetYield::TlsUpgrade(params), Step::TlsUpgrade(name, offered)) => {
                assert_eq!(params.host, name, "unexpected certificate host");
                assert_eq!(params.alpn, offered, "unexpected ALPN protocols");
                answer.reply(<V as Yields<NetTlsUpgrade>>::reply(Ok(())));
            }
            (NetYield::Close(handle), Step::Close(expected)) => {
                assert_eq!(handle, expected, "unexpected close");
                answer.buffers().remove(handle);
                answer.reply(<V as Yields<NetClose>>::reply(Ok(())));
            }
            (ask, step) => panic!("expected {step:?}, got {}", describe(&ask)),
        }
    }
}

/// A scripted stream running coroutines one after the other over
/// [`Managesieve`], its read buffer living as long as it does.
pub struct Scripted<'a> {
    buffer: ReadBuffer,
    script: Script<'a>,
}

impl<'a> Scripted<'a> {
    /// A stream answering `steps` in order.
    pub fn new(steps: &[Step<'a>]) -> Self {
        Self {
            buffer: ReadBuffer::new(256 * 1024, 64 * 1024 * 1024),
            script: Script::new(steps),
        }
    }

    /// Runs `coroutine` to completion against the next steps.
    pub fn pump<F: Future>(&mut self, coroutine: F) -> F::Output {
        let Self { buffer, script } = self;

        let coroutine = pin!(coroutine);
        let mut pump = Pump::<Managesieve, _, _>::new(coroutine, buffer);

        loop {
            match pump.resume() {
                PumpState::Yielded {
                    request: ManagesieveYield::Net(ask),
                    answer,
                } => script.answer(ask, answer),
                PumpState::Yielded {
                    request: ManagesieveYield::Random(len),
                    answer,
                } => {
                    let bytes = (0..len).map(|n| n as u8).collect();
                    answer.reply(ManagesieveOutput::Random(Ok(bytes)));
                }
                PumpState::Complete(output) => break output,
            }
        }
    }

    /// Checks every step was asked, then tells the bytes left unread.
    pub fn finish(mut self) -> Vec<u8> {
        self.script.done();
        self.buffer.view(HANDLE).data().to_vec()
    }
}

/// The request as a failed script names it.
pub fn describe(ask: &NetYield) -> String {
    match ask {
        NetYield::Write(params) => format!("Write({:?})", show(&params.bytes)),
        NetYield::Read(_) => String::from("Read"),
        NetYield::Connect(connect) => format!("Connect({connect:?})"),
        NetYield::TlsUpgrade(params) => format!("TlsUpgrade({params:?})"),
        NetYield::Close(handle) => format!("Close({handle:?})"),
        _ => String::from("a request no ManageSieve coroutine asks"),
    }
}

fn show(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
