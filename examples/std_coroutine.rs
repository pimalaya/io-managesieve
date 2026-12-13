//! # Coroutines by hand
//!
//! Drives the coroutines by hand over a blocking std stream: read the
//! greeting, authenticate, list the scripts, log out.
//!
//! This is the layer a caller reaches for when it owns its transport,
//! whatever that is. Every coroutine is pumped by the same loop over the
//! same read buffer, which is why the loop is written once here and
//! reused: bytes one response left unread reach the next coroutine.
//!
//! Run with:
//! `HOST=localhost PORT=4190 LOGIN=alice PASSWORD=secret cargo run --example std_coroutine`

use std::{
    env,
    future::Future,
    io::{Read, Write},
    net::TcpStream,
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
        authenticate::{ManagesieveAuthenticateOptions, managesieve_authenticate},
        greeting::managesieve_greeting_get,
        listscripts::managesieve_script_list,
        logout::managesieve_logout,
    },
    send::MAX_RESPONSE,
};
use io_net::{NetAnswer, NetOutput, NetReadParams, NetWriteParams, NetYield};
use io_sasl::rfc4616::plain::SaslPlainCreds;

const IO: Io<Managesieve> = Io::new();

const HANDLE: Handle = Handle(0);

fn main() {
    env_logger::init();

    let host = env::var("HOST").expect("HOST should be defined");
    let port: u16 = env::var("PORT")
        .expect("PORT should be defined")
        .parse()
        .expect("PORT should be a number");
    let login = env::var("LOGIN").expect("LOGIN should be defined");
    let password = env::var("PASSWORD").expect("PASSWORD should be defined");

    let mut stream = TcpStream::connect((host.as_str(), port)).expect("should connect");
    let mut buffer = ReadBuffer::new(4096, 2 * MAX_RESPONSE);

    let capabilities = run(
        &mut stream,
        &mut buffer,
        managesieve_greeting_get(IO, HANDLE),
    )
    .expect("should greet");
    println!("capabilities: {capabilities}");

    let creds = SaslPlainCreds {
        authzid: None,
        authcid: login,
        passwd: password.into(),
    };

    let opts = ManagesieveAuthenticateOptions {
        initial_response: true,
        ensure_capabilities: true,
        #[cfg(feature = "scram")]
        scram: Default::default(),
    };

    let auth = managesieve_authenticate(IO, HANDLE, creds, opts);
    let capabilities = run(&mut stream, &mut buffer, auth).expect("should authenticate");
    println!("owner: {:?}", capabilities.owner());

    let scripts = run(
        &mut stream,
        &mut buffer,
        managesieve_script_list(IO, HANDLE),
    )
    .expect("should list scripts");

    for script in scripts {
        println!("{script}");
    }

    run(&mut stream, &mut buffer, managesieve_logout(IO, HANDLE)).expect("should log out");
}

/// Pumps one coroutine to completion against a blocking stream.
fn run<F: Future>(stream: &mut TcpStream, buffer: &mut ReadBuffer, coroutine: F) -> F::Output {
    let coroutine = pin!(coroutine);
    let mut pump = Pump::<Managesieve, _, _>::new(coroutine, buffer);

    loop {
        match pump.resume() {
            PumpState::Yielded {
                request,
                mut answer,
            } => match request {
                ManagesieveYield::Net(NetYield::Write(NetWriteParams { bytes, .. })) => {
                    stream.write_all(&bytes).expect("should write");
                    answer.reply(ManagesieveOutput::Net(NetOutput::Write(Ok(()))));
                }
                ManagesieveYield::Net(NetYield::Read(NetReadParams { handle, .. })) => {
                    let spare = answer.spare(handle).expect("should have room");
                    let n = stream.read(spare).expect("should read");
                    answer.filled(handle, n);
                }
                _ => unreachable!("a command only reads and writes"),
            },
            PumpState::Complete(output) => return output,
        }
    }
}
