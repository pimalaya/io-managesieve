#![no_main]

//! Coverage-guided fuzz target for the two readers of a response:
//! `managesieve_response_read`, which every command ends on, and the
//! line-at-a-time reader of `managesieve_authenticate`. The same bytes
//! are split into arbitrary reads and followed by EOF, under three
//! oracles.
//!
//! Neither reader panics, nor asks for a read once EOF was reported.
//!
//! The splits change nothing: after each read, `managesieve_response_read`
//! stands where `ManagesieveResponse::parse` stands on the bytes fed so
//! far, waiting, failing or complete alike, down to the bytes left
//! unread in the host's buffer.
//!
//! The splits cost nothing: what a reader allocates is bounded by the
//! bytes it was fed, however many reads carried them. A reader starting
//! over at each read builds its tokens again each time, and its count
//! leaves that bound. The host's buffer is not counted: only what a
//! resume of the coroutine allocates is.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    pin::pin,
};

use arbitrary::Arbitrary;
use io_free::{
    buffer::{Handle, HostBuffers, ReadBuffer},
    io::Io,
    pump::{Pump, PumpState},
};
use io_managesieve::{
    coroutine::{Managesieve, ManagesieveOutput, ManagesieveYield},
    rfc5804::{
        authenticate::{ManagesieveAuthenticateOptions, managesieve_authenticate},
        response::ManagesieveResponse,
    },
    send::{MAX_RESPONSE, ManagesieveCommandSendError, managesieve_response_read},
};
use io_net::{NetAnswer, NetOutput, NetReadParams, NetYield};
use io_sasl::rfc4616::plain::SaslPlainCreds;
use libfuzzer_sys::fuzz_target;

const IO: Io<Managesieve> = Io::new();

const HANDLE: Handle = Handle(0);

/// The bytes a reader may allocate whatever it is fed.
const MAX_ALLOCATED: usize = 4096;

/// The bytes a reader may allocate on top, per byte it is fed.
const MAX_ALLOCATED_PER_BYTE: usize = 512;

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

thread_local! {
    static ALLOCATED: Cell<usize> = const { Cell::new(0) };
}

/// The system allocator, counting the bytes each thread asks it for.
struct CountingAllocator;

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATED.with(|allocated| allocated.set(allocated.get() + layout.size()));

        // SAFETY: the caller upholds the contract of `GlobalAlloc::alloc`
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from `System` through this allocator
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATED.with(|allocated| allocated.set(allocated.get() + new_size));

        // SAFETY: `ptr` came from `System` through this allocator
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

/// What a server sends, and how the transport splits it.
#[derive(Arbitrary, Debug)]
struct Input {
    /// The size of each read less one, cycled over until the wire is
    /// spent. Empty means one byte per read.
    sizes: Vec<u8>,
    wire: Vec<u8>,
}

fuzz_target!(|input: Input| {
    let mut sizes = input
        .sizes
        .iter()
        .map(|size| usize::from(*size) + 1)
        .cycle();
    let mut rest = input.wire.as_slice();
    let mut reads = Vec::new();

    while !rest.is_empty() {
        let size = sizes.next().unwrap_or(1).min(rest.len());
        let (read, tail) = rest.split_at(size);

        reads.push(read);
        rest = tail;
    }

    check_response_read(&reads);
    check_authenticate(&reads);
});

fn check_response_read(reads: &[&[u8]]) {
    let coroutine = pin!(managesieve_response_read(IO, HANDLE));
    let mut buffer = ReadBuffer::new(4096, 2 * MAX_RESPONSE);
    let mut pump = Pump::<Managesieve, _, _>::new(coroutine, &mut buffer);
    let mut reads = reads.iter();
    let mut fed = Vec::new();
    let mut allocated = 0;
    let mut eof = false;

    let output = loop {
        let before = ALLOCATED.get();
        let state = pump.resume();
        allocated += ALLOCATED.get() - before;

        assert!(
            allocated <= MAX_ALLOCATED + MAX_ALLOCATED_PER_BYTE * fed.len(),
            "{} bytes fed allocated {allocated}",
            fed.len()
        );

        match state {
            PumpState::Yielded {
                request: ManagesieveYield::Net(NetYield::Read(NetReadParams { handle, .. })),
                mut answer,
            } => {
                assert!(!eof, "asks for a read after EOF");
                assert_eq!(ManagesieveResponse::parse(&fed), Ok(None));

                let read = reads.next().copied().unwrap_or_default();
                eof = read.is_empty();
                fed.extend_from_slice(read);

                let spare = answer.spare(handle).expect("buffer room");
                spare[..read.len()].copy_from_slice(read);
                answer.filled(handle, read.len());
            }
            PumpState::Yielded { .. } => panic!("a reader asks nothing but reads"),
            PumpState::Complete(output) => break output,
        }
    };

    drop(pump);
    let whole = ManagesieveResponse::parse(&fed);

    match output {
        Ok(response) => {
            let Ok(Some((expected, consumed))) = whole else {
                panic!("complete where the whole is {whole:?}");
            };

            assert_eq!(response, expected);
            assert_eq!(buffer.view(HANDLE).data(), &fed[consumed..]);
        }
        Err(ManagesieveCommandSendError::Eof) => assert_eq!(whole, Ok(None)),
        Err(ManagesieveCommandSendError::ParseResponse(err)) => assert_eq!(whole, Err(err)),
        Err(ManagesieveCommandSendError::ResponseTooLarge) => {
            assert!(fed.len() >= MAX_RESPONSE);
        }
        Err(ManagesieveCommandSendError::Net(err)) => panic!("the host failed nothing: {err}"),
    }
}

fn check_authenticate(reads: &[&[u8]]) {
    let creds = SaslPlainCreds {
        authzid: None,
        authcid: String::from("alice"),
        passwd: String::from("secret").into(),
    };

    let opts = ManagesieveAuthenticateOptions::default();
    let coroutine = pin!(managesieve_authenticate(IO, HANDLE, creds, opts));
    let mut buffer = ReadBuffer::new(4096, 2 * MAX_RESPONSE);
    let mut pump = Pump::<Managesieve, _, _>::new(coroutine, &mut buffer);
    let mut reads = reads.iter();
    let mut fed = 0;
    let mut allocated = 0;
    let mut eof = false;

    loop {
        let before = ALLOCATED.get();
        let state = pump.resume();
        allocated += ALLOCATED.get() - before;

        assert!(
            allocated <= MAX_ALLOCATED + MAX_ALLOCATED_PER_BYTE * fed,
            "{fed} bytes fed allocated {allocated}"
        );

        match state {
            PumpState::Yielded {
                request: ManagesieveYield::Net(NetYield::Write(_)),
                answer,
            } => answer.reply(ManagesieveOutput::Net(NetOutput::Write(Ok(())))),
            PumpState::Yielded {
                request: ManagesieveYield::Net(NetYield::Read(NetReadParams { handle, .. })),
                mut answer,
            } => {
                assert!(!eof, "asks for a read after EOF");

                let read = reads.next().copied().unwrap_or_default();
                eof = read.is_empty();
                fed += read.len();

                let spare = answer.spare(handle).expect("buffer room");
                spare[..read.len()].copy_from_slice(read);
                answer.filled(handle, read.len());
            }
            PumpState::Yielded { .. } => panic!("the exchange asks nothing but reads and writes"),
            PumpState::Complete(_) => return,
        }
    }
}
