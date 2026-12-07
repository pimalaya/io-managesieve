//! # ManageSieve std client
//!
//! [`ManagesieveClientStd`], the blocking implementation of
//! [`ManagesieveClient`], answering every request with pimalaya-stream's
//! [`NetHost`] on the stream its session opened.

use core::{
    fmt,
    future::Future,
    pin::{Pin, pin},
};

use io_free::{
    buffer::ReadBuffer,
    net::Handle,
    pump::{Pump, PumpState},
};
use pimalaya_stream::net::NetHost;
use url::Url;

use crate::{
    client::{
        HANDLE, ManagesieveClient,
        connect::{ManagesieveClientConnect, ManagesieveClientConnectOptions},
        error::ManagesieveClientError,
    },
    coroutine::{Managesieve, ManagesieveYield},
    rfc5804::capability::ManagesieveCapabilities,
    send::MAX_RESPONSE,
    session::{ManagesieveSessionOpenData, ManagesieveSessionOpenError},
};

/// The capacity the read buffer starts with.
const READ_BUFFER_SIZE: usize = 16 * 1024;

/// The most the read buffer grows to: past the largest response a command
/// reads, so that a response too long fails in its coroutine, with
/// [`ResponseTooLarge`], before the buffer is full.
///
/// [`ResponseTooLarge`]: crate::send::ManagesieveCommandSendError::ResponseTooLarge
const READ_BUFFER_LIMIT: usize = 2 * MAX_RESPONSE;

/// Std-blocking ManageSieve client: pimalaya-stream's [`NetHost`], the
/// handle of the stream its commands run on and the buffer the
/// coroutines read its responses in.
///
/// It is built by [`connect`](Self::connect) only, the host opening the
/// stream. The buffer outlives every command, so bytes a response left
/// unread reach the next command, and a TLS upgrade asked while any is
/// unread is refused before the host sees it: plaintext never passes for
/// bytes read over TLS.
///
/// Once a command failed with an error whose
/// [`is_connection_lost`](ManagesieveClientError::is_connection_lost) is
/// true, every command is refused unwritten with
/// [`ManagesieveClientError::ConnectionLost`]: what is left of a response
/// on the stream would answer it, or the session on it is over. A new
/// client from [`connect`](Self::connect) reconnects.
pub struct ManagesieveClientStd {
    host: NetHost,
    handle: Handle,
    buffer: ReadBuffer,
    lost: bool,
}

impl ManagesieveClientStd {
    /// End-to-end connect: TCP/TLS, greeting, optional STARTTLS with a
    /// second capability read, optional SASL.
    ///
    /// `sieve://` is plain TCP, `sieves://` is implicit TLS and
    /// `unix://` is a local socket reaching a proxy; both network
    /// schemes default to port 4190, which is the only one ManageSieve
    /// registers. `opts.session.starttls = true` is only valid on a TCP
    /// transport.
    ///
    /// Every protocol decision belongs to the session coroutine and to
    /// [`ManagesieveClientConnectOptions::prepare`]; this method builds
    /// a [`NetHost`] from what the preparation returns and pumps the
    /// session, the commands then running on the handle it opened.
    ///
    /// Returns the client and the capabilities the server last reported.
    pub fn connect(
        url: &Url,
        opts: ManagesieveClientConnectOptions,
    ) -> Result<(Self, ManagesieveCapabilities), ManagesieveClientError> {
        let ManagesieveClientConnect {
            tls,
            proxy,
            read_timeout,
            open,
        } = opts.prepare(url)?;

        let mut host = NetHost::new(tls, proxy);
        host.set_read_timeout(read_timeout);
        host.set_connect_timeout(read_timeout);
        host.set_write_timeout(read_timeout);

        let mut client = Self::with_host(host, HANDLE);
        let capabilities = client.session_open(open)?;

        Ok((client, capabilities))
    }

    /// Builds a client running its commands on `handle` of `host`.
    fn with_host(host: NetHost, handle: Handle) -> Self {
        Self {
            host,
            handle,
            buffer: ReadBuffer::new(READ_BUFFER_SIZE, READ_BUFFER_LIMIT),
            lost: false,
        }
    }

    /// Runs the session `open`, then runs the commands on the handle it
    /// opened.
    fn session_open<F>(
        &mut self,
        open: F,
    ) -> Result<ManagesieveCapabilities, ManagesieveClientError>
    where
        F: Future<
            Output = Result<(Handle, ManagesieveSessionOpenData), ManagesieveSessionOpenError>,
        >,
    {
        let (handle, data) = self.run(open)?;
        self.handle = handle;

        Ok(data.capabilities)
    }

    /// Runs a coroutine over [`Managesieve`] to completion, each network
    /// request answered by the host, a read asking no timeout waiting the
    /// host's read timeout at most.
    ///
    /// The coroutine comes behind a trait object, so this loop compiles
    /// once per output type, not once per command.
    fn pump<O>(&mut self, coroutine: Pin<&mut dyn Future<Output = O>>) -> O {
        let Self { host, buffer, .. } = self;
        let mut pump = Pump::<Managesieve, _, _>::new(coroutine, buffer);

        loop {
            match pump.resume() {
                PumpState::Yielded {
                    request: ManagesieveYield::Net(ask),
                    answer,
                } => host.answer(ask, answer),
                PumpState::Complete(output) => break output,
            }
        }
    }
}

impl ManagesieveClient for ManagesieveClientStd {
    fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, ManagesieveClientError>
    where
        F: Future<Output = Result<T, E>>,
        ManagesieveClientError: From<E>,
    {
        if self.lost {
            return Err(ManagesieveClientError::ConnectionLost);
        }

        let coroutine = pin!(coroutine);
        let output = self.pump(coroutine).map_err(ManagesieveClientError::from);

        if output
            .as_ref()
            .is_err_and(ManagesieveClientError::is_connection_lost)
        {
            self.lost = true;
        }

        output
    }

    fn handle(&self) -> Handle {
        self.handle
    }
}

impl fmt::Debug for ManagesieveClientStd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagesieveClientStd")
            .field("handle", &self.handle)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use alloc::{format, string::String, vec::Vec};

    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        thread,
    };

    use io_free::net::{Handle, NetEndpoint};
    use pimalaya_stream::{net::NetHost, proxy::Proxy};
    use url::Url;

    use crate::{
        client::{
            HANDLE, IO, ManagesieveClient, connect::ManagesieveClientConnectOptions,
            std::ManagesieveClientStd,
        },
        session::ManagesieveSessionOpenError,
    };

    /// A client built by `connect` runs its commands on the stream its
    /// session opened, the greeting already read; with a first
    /// connection on the host, that stream is not the default handle.
    #[test]
    fn a_connected_client_runs_its_commands_on_the_opened_handle() {
        let (port, server) = serve(|stream| {
            stream.write_all(b"OK\r\n").unwrap();
            let mut noop = [0; 6];
            stream.read_exact(&mut noop).unwrap();
            assert_eq!(&noop, b"NOOP\r\n");
            stream.write_all(b"OK\r\n").unwrap();
        });

        let url = Url::parse(&format!("sieve://127.0.0.1:{port}")).unwrap();
        let opts = ManagesieveClientConnectOptions {
            proxy: Proxy::None,
            ..Default::default()
        };
        let (mut client, _) = ManagesieveClientStd::connect(&url, opts).unwrap();
        assert_eq!(client.handle(), HANDLE);
        client.noop(None).unwrap();
        drop(client);
        server.join().unwrap();

        let (first, idle) = serve(|_| {});
        let (second, server) = serve(|stream| {
            stream.write_all(b"OK\r\n").unwrap();
            let mut noop = [0; 6];
            stream.read_exact(&mut noop).unwrap();
            assert_eq!(&noop, b"NOOP\r\n");
            stream.write_all(b"OK\r\n").unwrap();
        });

        let host = NetHost::new(Default::default(), Proxy::None);
        let mut client = ManagesieveClientStd::with_host(host, HANDLE);
        let endpoint = NetEndpoint::Tcp {
            host: String::from("127.0.0.1"),
            port: first,
        };

        let opened = client.run(async {
            let connect = IO.connect(endpoint, Default::default()).await;
            connect.map_err(ManagesieveSessionOpenError::from)
        });
        assert_eq!(opened.unwrap(), HANDLE);

        let url = Url::parse(&format!("sieve://127.0.0.1:{second}")).unwrap();
        let opts = ManagesieveClientConnectOptions {
            proxy: Proxy::None,
            ..Default::default()
        };
        let open = opts.prepare(&url).unwrap().open;
        client.session_open(open).unwrap();

        assert_eq!(client.handle(), Handle(1));
        client.noop(None).unwrap();
        drop(client);
        server.join().unwrap();
        idle.join().unwrap();
    }

    /// Starts a server running `script` on its first connection, then
    /// checking the client wrote nothing more before closing.
    fn serve(
        script: impl FnOnce(&mut TcpStream) + Send + 'static,
    ) -> (u16, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            script(&mut stream);

            let mut rest = Vec::new();
            let _ = stream.read_to_end(&mut rest);
            assert!(
                rest.is_empty(),
                "written after the connection was lost: {}",
                String::from_utf8_lossy(&rest)
            );
        });

        (port, server)
    }
}
