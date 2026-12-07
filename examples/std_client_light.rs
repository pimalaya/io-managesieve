//! # Light std client
//!
//! A session opened without TLS nor authentication, then one method per
//! command.
//!
//! Nothing here negotiates TLS, so the connection is cleartext: PLAIN
//! would be refused, which is the point of
//! [`std_client_full`](std_client_full), the example that secures and
//! authenticates.
//!
//! Run with: `URL=sieve://localhost:4190 cargo run --example std_client_light`

use std::{env, error::Error};

use io_managesieve::client::{
    ManagesieveClient, connect::ManagesieveClientConnectOptions, std::ManagesieveClientStd,
};
use url::Url;

fn main() -> Result<(), Box<dyn Error>> {
    env_logger::init();

    let url = Url::parse(&env::var("URL")?)?;
    let opts = ManagesieveClientConnectOptions::default();
    let (mut client, capabilities) = ManagesieveClientStd::connect(&url, opts)?;

    println!("implementation: {:?}", capabilities.implementation());
    println!("sieve extensions: {:?}", capabilities.sieve());
    println!("sasl mechanisms: {:?}", capabilities.sasl());

    client.logout()?;

    Ok(())
}
