//! # Session on a catalogue
//!
//! Opens a session on a catalogue of io-net-std, io-env-std and
//! io-random-std modules: the connection, the greeting, STARTTLS when the
//! URL is `sieve://`, then PLAIN; lists the scripts and logs out. The net
//! module owns the TLS settings, the system proxy and the deadlines.
//!
//! Run with:
//! `URL=sieves://mail.example.org LOGIN=alice PASSWORD=secret cargo run --example session --features url`

use std::{env, error::Error, sync::Arc, time::Duration};

use io_free::{app::READ_CAPACITY, buffer::ReadBuffers, run::Run};
use io_managesieve::{
    client::ManagesieveRun,
    send::MAX_RESPONSE,
    session::{ManagesieveSessionOpenOptions, ManagesieveSessionTransport},
};
use io_net::NetAsk;
use io_net_std::view::NetView;
use io_sasl::rfc4616::plain::SaslPlainCreds;
use url::Url;

io_free::app! {
    net: io_net_std;
    env: io_env_std;
    random: io_random_std;
}

/// The application's configuration: the net view alone, shared with the
/// net module.
struct Config(Arc<NetView>);

impl AsRef<Arc<NetView>> for Config {
    fn as_ref(&self) -> &Arc<NetView> {
        &self.0
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    env_logger::init();

    let url = Url::parse(&env::var("URL")?)?;
    let transport = ManagesieveSessionTransport::from_url(&url)?;

    let creds = SaslPlainCreds {
        authzid: None,
        authcid: env::var("LOGIN")?,
        passwd: env::var("PASSWORD")?.into(),
    };

    let opts = ManagesieveSessionOpenOptions {
        starttls: url.scheme() == "sieve",
        ..Default::default()
    };

    let timeout = Some(Duration::from_secs(60));

    let view = NetView {
        connect_timeout: timeout,
        read_timeout: timeout,
        write_timeout: timeout,
        ..Default::default()
    };

    let mut app = App::new(&Config(Arc::new(view)));
    app.buffers = ReadBuffers::new(READ_CAPACITY, 2 * MAX_RESPONSE);

    let sasl = Some(creds.into());
    let (mut session, data) = app.managesieve_session_open(&transport, sasl, opts)?;
    println!("{}", data.capabilities);

    for script in app.managesieve_script_list(&mut session)? {
        println!("{script}");
    }

    app.managesieve_logout(&mut session)?;
    app.run(|io| io.close(session.handle))?;

    Ok(())
}
