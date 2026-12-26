//! # Dripped reads
//!
//! What a response costs when it arrives a few bytes at a time.
//!
//! A peer chooses how its bytes are split over the reads, so the work a
//! response costs has to follow its size rather than the number of
//! reads it took. A clock is nothing a test can assert on, so these
//! count the bytes the coroutines allocate instead: a reader starting
//! over at each read builds its tokens and copies its literals again,
//! and the count shows it.
//!
//! The host here answers each read with the next canned piece, out of a
//! read buffer allocated before the count starts.

#![cfg(feature = "client")]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    future::Future,
    pin::pin,
};

use io_free::{
    buffer::{Handle, ReadBuffer},
    io::Io,
    pump::{Pump, PumpState},
};
use io_managesieve::{
    coroutine::{Managesieve, ManagesieveOutput, ManagesieveYield},
    rfc5804::{
        authenticate::{
            ManagesieveAuthenticateError, ManagesieveAuthenticateOptions, managesieve_authenticate,
        },
        listscripts::managesieve_script_list,
    },
    send::{ManagesieveCommandSendError, managesieve_response_read},
};
use io_net::{NetAnswer, NetOutput, NetReadParams, NetYield};
use io_sasl::rfc4616::plain::SaslPlainCreds;

const IO: Io<Managesieve> = Io::new();

const HANDLE: Handle = Handle(0);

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

#[test]
fn a_dripped_response_costs_in_proportion_to_its_size() {
    let small = listscripts_cost(100);
    let large = listscripts_cost(400);

    assert!(
        large < 6 * small,
        "4 times the response allocated {large} bytes against {small}"
    );
}

#[test]
fn a_dripped_response_copies_a_literal_once() {
    let script = vec![b'#'; 64 * 1024];

    let mut wire = format!("{{{}}}\r\n", script.len()).into_bytes();
    wire.extend_from_slice(&script);
    let head = wire.len();
    wire.extend_from_slice(&[b' '; 256]);
    wire.extend_from_slice(b"\r\nOK\r\n");

    let mut reads = vec![&wire[..head]];
    reads.extend(wire[head..].chunks(1));

    let (response, allocated) = drip(managesieve_response_read(IO, HANDLE), &reads);

    assert_eq!(response.unwrap().data[0].string(0).unwrap(), script);
    assert!(
        allocated < 8 * wire.len(),
        "{} bytes on the wire allocated {allocated}",
        wire.len()
    );
}

#[test]
fn a_dripped_challenge_copies_a_literal_once() {
    let challenge = vec![b'A'; 64 * 1024];

    let mut head = format!("{{{}}}\r\n", challenge.len()).into_bytes();
    head.extend_from_slice(&challenge);

    let creds = SaslPlainCreds {
        authzid: None,
        authcid: String::from("alice"),
        passwd: String::from("secret").into(),
    };

    let opts = ManagesieveAuthenticateOptions::default();
    let auth = managesieve_authenticate(IO, HANDLE, creds, opts);

    let mut reads = vec![head.as_slice()];
    reads.extend([b" ".as_slice(); 256]);

    let (output, allocated) = drip(auth, &reads);

    assert!(matches!(
        output,
        Err(ManagesieveAuthenticateError::Send(
            ManagesieveCommandSendError::Eof
        ))
    ));
    assert!(
        allocated < 8 * head.len(),
        "{} bytes on the wire allocated {allocated}",
        head.len()
    );
}

/// The bytes allocated listing `scripts` scripts, one byte per read.
fn listscripts_cost(scripts: usize) -> usize {
    let mut wire = Vec::new();

    for index in 0..scripts {
        wire.extend_from_slice(format!("\"script-{index:06}\"\r\n").as_bytes());
    }

    wire.extend_from_slice(b"OK\r\n");

    let reads: Vec<&[u8]> = wire.chunks(1).collect();
    let (found, allocated) = drip(managesieve_script_list(IO, HANDLE), &reads);

    assert_eq!(found.unwrap().len(), scripts);
    allocated
}

/// Runs `coroutine`, answering its writes with success and its reads
/// with `reads` in turn, then with the end of the stream, and returns
/// its output with the bytes it allocated.
fn drip<F: Future>(coroutine: F, reads: &[&[u8]]) -> (F::Output, usize) {
    let coroutine = pin!(coroutine);
    let mut buffer = ReadBuffer::new(128 * 1024, 128 * 1024);
    let mut reads = reads.iter();

    let before = ALLOCATED.get();
    let mut pump = Pump::<Managesieve, _, _>::new(coroutine, &mut buffer);

    let output = loop {
        match pump.resume() {
            PumpState::Yielded {
                request,
                mut answer,
            } => match request {
                ManagesieveYield::Net(NetYield::Write(_)) => {
                    answer.reply(ManagesieveOutput::Net(NetOutput::Write(Ok(()))))
                }
                ManagesieveYield::Net(NetYield::Read(NetReadParams { handle, .. })) => {
                    let bytes = reads.next().copied().unwrap_or_default();
                    let spare = answer.spare(handle).expect("read buffer full");
                    spare[..bytes.len()].copy_from_slice(bytes);
                    answer.filled(handle, bytes.len());
                }
                _ => unreachable!("the readers only read and write"),
            },
            PumpState::Complete(output) => break output,
        }
    };

    drop(pump);
    (output, ALLOCATED.get() - before)
}
