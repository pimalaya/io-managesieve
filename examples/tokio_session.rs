//! # Session on tokio
//!
//! Opens a session on an async runtime, to show that the protocol
//! knowledge lives in the coroutine rather than in the std client.
//!
//! [`managesieve_session_open`] asks transport requests alongside reads
//! and writes, so a host answers them with whatever sockets it has. This
//! one answers with tokio's between two resumes of the pump, and refuses
//! the TLS requests: adding them is a tokio-rustls connector and nothing
//! else about the exchange changes.
//!
//! Run with:
//! `URL=sieve://localhost:4190 cargo run --example tokio_session --features url`

use std::{env, error::Error, io, pin::pin};

use io_free::{
    buffer::ReadBuffer,
    io::Io,
    net::{
        Handle, NetConnect, NetEndpoint, NetError, NetOutput, NetRead, NetTlsUpgrade, NetWrite,
        NetYield,
    },
    pump::{Pump, PumpState},
};
use io_managesieve::{
    coroutine::{Managesieve, ManagesieveOutput, ManagesieveYield},
    send::MAX_RESPONSE,
    session::{
        ManagesieveSessionOpenOptions, ManagesieveSessionTransport, managesieve_session_open,
    },
};
use io_sasl::mechanism::Sasl;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use url::Url;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    env_logger::init();

    let url = Url::parse(&env::var("URL")?)?;
    let transport = ManagesieveSessionTransport::from_url(&url)?;
    let opts = ManagesieveSessionOpenOptions::default();

    let io = Io::<Managesieve>::new();
    let session = pin!(managesieve_session_open(io, &transport, None::<Sasl>, opts));
    let buffer = ReadBuffer::new(4096, 2 * MAX_RESPONSE);
    let mut pump = Pump::<Managesieve, _, _>::new(session, buffer);
    let mut stream: Option<TcpStream> = None;

    let (_, data) = loop {
        let (request, mut answer) = match pump.resume() {
            PumpState::Yielded { request, answer } => (request, answer),
            PumpState::Complete(output) => break output?,
        };

        match request {
            ManagesieveYield::Net(NetYield::Connect(connect)) => {
                let NetEndpoint::Tcp { host, port } = connect.endpoint else {
                    answer.fail::<NetConnect>(refused("only plain TCP here"));
                    continue;
                };

                match TcpStream::connect((host.as_str(), port)).await {
                    Ok(tcp) => {
                        stream = Some(tcp);
                        answer.reply(ManagesieveOutput::Net(NetOutput::Connect(Ok(Handle(0)))));
                    }
                    Err(err) => answer.fail::<NetConnect>(NetError::failed(err)),
                }
            }
            ManagesieveYield::Net(NetYield::TlsUpgrade(_)) => {
                answer.fail::<NetTlsUpgrade>(refused("no TLS connector here"));
            }
            ManagesieveYield::Net(NetYield::Write((_, bytes))) => {
                let tcp = stream.as_mut().expect("stream should be open");

                match tcp.write_all(&bytes).await {
                    Ok(()) => answer.reply(ManagesieveOutput::Net(NetOutput::Write(Ok(())))),
                    Err(err) => answer.fail::<NetWrite>(NetError::failed(err)),
                }
            }
            ManagesieveYield::Net(NetYield::Read((handle, _))) => {
                let tcp = stream.as_mut().expect("stream should be open");
                let spare = answer.spare(handle)?;

                match tcp.read(spare).await {
                    Ok(n) => answer.filled(handle, n),
                    Err(err) => answer.fail::<NetRead>(NetError::failed(err)),
                }
            }
            ManagesieveYield::Net(NetYield::Close(_)) => {
                stream = None;
                answer.reply(ManagesieveOutput::Net(NetOutput::Close(Ok(()))));
            }
        }
    };

    println!("{}", data.capabilities);

    Ok(())
}

/// The failure of a request this host does not serve.
fn refused(reason: &str) -> NetError {
    NetError::failed(io::Error::new(io::ErrorKind::Unsupported, reason))
}
