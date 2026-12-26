---
cairn: spec
capability: packaging
status: current
---

# Packaging

### Requirement: no_std
`#![no_std]` SHALL be unconditional and `extern crate alloc` SHALL be declared. The crate SHALL NOT declare `extern crate std`.

### Requirement: Feature layers
The features SHALL follow the family layering (GUIDELINES.md cargo-006). `client`, on by default, SHALL gate the client side of the protocol: `coroutine`, `send`, `session`, every command module of `rfc5804` but `response`, and the extension traits of `client` with their session and error, with the deps only they need (`base64`, `io-free`, `io-net`, `io-random`, `io-sasl` and its client side, `log`, `secrecy`). Without it only the response vocabulary SHALL compile: `rfc5804::response` and the lexer it reads with. `url` SHALL add the session's URL reading. `pim` SHALL imply `client` and `scram` and add the module `pim`, io-pim's backend over a ManageSieve session: `ManagesievePimConfig` (the transport, the session options, the SASL mechanism), whose session opens through `managesieve_session_connect` then `managesieve_session_start`, a refused authentication coded `Secret` and any other failure `Session`, is kept alive by NOOP and closed by LOGOUT, its reply waited for 5 seconds at most, or as long as the host waits on any read when it takes no deadline (io-net's `NetTimeoutRefused`), whatever it says, and which declares no capability. No feature SHALL select a TLS provider, nor build a host.

### Requirement: SASL features
`scram`, on by default, SHALL imply `client`, pull the crypto crates the exchange needs and no randomness, the AUTHENTICATE coroutine asking its host the random bytes of a nonce left empty. It SHALL enable both io-sasl SCRAM features: RFC 5804 section 2.1 tells client implementations to implement SCRAM-SHA-1, so a default build carrying only the SHA-2 profiles would not conform.

`cram-md5` SHALL imply `client` and stay off, a weak mechanism reaching a build only by request. The io-sasl dependency SHALL name no preparation feature: io-sasl prepares the credentials of PLAIN and SCRAM in every build, which is what RFC 5804 section 2.1 requires of a client.

### Requirement: Dependencies
The vocabulary SHALL depend on no crate, and the coroutine layer only on `base64`, `io-free`, `io-net`, `io-random`, `io-sasl`, `log` and `secrecy`; no error SHALL be derived by a crate. `base64`, `io-free`, `io-net`, `io-pim`, `io-random`, `io-sasl`, `log`, `secrecy` and `url` SHALL be optional and pulled by the features needing them. A TLS implementation SHALL NOT be a direct dependency. The hosts (io-net-std, io-env-std, io-random-std) SHALL be dev-dependencies only, for the example. While io-free, its domain and host crates, io-http and io-socks are unpublished, they SHALL be taken from git by `[patch.crates-io]` pins, io-free, io-net, io-env, io-random, io-net-std, io-env-std, io-random-std, io-socks and, for `pim`, io-pim, io-fs, io-notify and io-process on their `master` branch, io-http and pimalaya-config on `coroutine-v2`, and deny.toml SHALL allow those git sources.

### Requirement: Layout
The source tree SHALL mirror the specification: `rfc5804` holds the whole protocol, one module per command plus `response` and `capability`. Code spanning the commands SHALL live at the crate root: `coroutine`, `send`, `session`, `client` and the private `utils`. `client` SHALL be split by concern: src/client.rs the extension traits, their bound and the session; src/client/error.rs their error. No `pub use` SHALL re-export an item under a second path.

### Requirement: Layout guard
Every file under src/, tests/ and examples/ SHALL open with a `//! # Title` header (GUIDELINES inline-001), order its imports core, alloc, std, third-party, crate (crate-004) and its items consts first, the file's own error next, each type followed by its inherent then its trait impls (crate-010), as the family guard .github/scripts/check-rust-layout.sh checks it.
