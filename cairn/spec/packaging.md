---
cairn: spec
capability: packaging
status: current
---

# Packaging

### Requirement: no_std
`#![no_std]` SHALL be unconditional and `extern crate alloc` SHALL be declared. `extern crate std` SHALL sit behind the `std` feature and nowhere else.

### Requirement: Feature layers
The features SHALL follow the family layering (GUIDELINES.md cargo-006). `client`, on by default, SHALL gate the client side of the protocol: `coroutine`, `send`, `session`, every command module of `rfc5804` but `response`, and the client traits of `client` with their error, `IO` and `HANDLE`, with the deps only they need (`base64`, `io-free`, `io-sasl` and its client side, `log`, `secrecy`). Without it only the response vocabulary SHALL compile: `rfc5804::response` and the lexer it reads with. `connect` SHALL gate the runtime-free connect preparation (`client::connect`: the options, `prepare`, `MANAGESIEVE_READ_TIMEOUT`), imply `client` and `url`, and pull pimalaya-stream with `std` and `rand`, the preparation being the only code drawing a SCRAM client nonce. `std`, on by default, SHALL gate the std-blocking client (`client::std`), imply `connect`, and pull pimalaya-stream's `net`. No feature SHALL select a TLS provider.

### Requirement: SASL features
`scram` SHALL imply `client`, pull the crypto crates the exchange needs and SHALL NOT pull `rand`, the coroutines taking the client nonce with the credentials, so that the coroutine layer with `scram` builds without std. It SHALL enable both io-sasl SCRAM features: RFC 5804 section 2.1 tells client implementations to implement SCRAM-SHA-1, so a default build carrying only the SHA-2 profiles would not conform.

`cram-md5` SHALL imply `client` and stay off, a weak mechanism reaching a build only by request. The io-sasl dependency SHALL name no preparation feature: io-sasl prepares the credentials of PLAIN and SCRAM in every build, which is what RFC 5804 section 2.1 requires of a client.

### Requirement: Dependencies
The vocabulary SHALL depend on no crate, and the coroutine layer only on `base64`, `io-free`, `io-sasl`, `log` and `secrecy`; no error SHALL be derived by a crate. `base64`, `io-free`, `io-sasl`, `log`, `pimalaya-stream`, `rand`, `secrecy` and `url` SHALL be optional and pulled by the features needing them. A TLS implementation SHALL NOT be a direct dependency. While io-free, io-proxy and pimalaya-stream are unpublished, they SHALL be taken from git by `[patch.crates-io]` pins, io-free on its `master` branch and the others on their `coroutine-v2` branches, io-proxy because pimalaya-stream's `net` code needs its branch and a pin does not reach dependents, and deny.toml SHALL allow those git sources.

### Requirement: Layout
The source tree SHALL mirror the specification: `rfc5804` holds the whole protocol, one module per command plus `response` and `capability`. Code spanning the commands SHALL live at the crate root: `coroutine`, `send`, `session`, `client` and the private `utils`. `client` SHALL be split by concern: src/client.rs the trait macro, `IO` and `HANDLE`; src/client/error.rs, src/client/connect.rs and src/client/std.rs, leaving room for a client/tokio.rs. No `pub use` SHALL re-export an item under a second path.

### Requirement: Layout guard
Every file under src/, tests/ and examples/ SHALL open with a `//! # Title` header (GUIDELINES inline-001), order its imports core, alloc, std, third-party, crate (crate-004) and its items consts first, the file's own error next, each type followed by its inherent then its trait impls (crate-010), as the family guard .github/scripts/check-rust-layout.sh checks it.
