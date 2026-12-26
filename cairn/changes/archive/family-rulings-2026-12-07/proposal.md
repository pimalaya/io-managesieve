---
cairn: change
id: family-rulings-2026-12-07
status: landed
created: 2026-12-07
---

# The family rulings of 2026-12-07

## Why

The owner reviewed io-smtp on 2026-12-07 and ruled for the whole family (io-free cairn/changes/family-migration, section "Owner rulings, 2026-12-07 (io-smtp review)"). io-smtp carried them first (its change the-owner-review, commits 2fce2cb, a148a84 and 5029a59); this crate follows its shapes and names. The libraries go to 1.0.0 at the merge, so the breaks below need no version bump.

## What

1. Tests (ruling 1): src/ keeps only the unit tests of private items. The scripted host of src/coroutine/script.rs moves to tests/scripted/mod.rs, which implements `ManagesieveClient` itself; every test going through the public API moves to tests/: tests/commands.rs (send and one module per command), tests/response.rs, tests/session.rs, tests/client.rs, and an `authenticate` module in tests/mechanisms.rs. Two tests stay in src/: the lexer's (src/utils.rs, a private module) and the std client on a host it did not open (src/client/std.rs, needing the private `with_host` and `session_open`).
2. Options rename (ruling 2): `ManagesieveClientStdConnectOptions` becomes `ManagesieveClientConnectOptions`: it holds pimalaya-stream's `Tls` and `Proxy`, no blocking runtime.
3. Client split (ruling 3, as io-smtp a148a84): src/client.rs keeps the trait macro, `IO` and `HANDLE`; src/client/error.rs holds `ManagesieveClientError`; src/client/connect.rs the runtime-free preparation, `ManagesieveClientConnectOptions::prepare` returning `ManagesieveClientConnect` (host settings and session coroutine), behind a new `connect` feature pulling pimalaya-stream's `std` but not `net`; src/client/std.rs `ManagesieveClientStd`, `std` implying `connect`. The re-exports go (`pub use connect::ManagesieveClientStdConnectOptions`, `pub use crate::session::{default_alpn, default_port}`), and so do the duplicates `ManagesieveClientStd::default_alpn` and `default_port`.
4. The guard (ruling 5): every file under src/, tests/ and examples/ opens with a `//! # Title` header; imports and items follow crate-004 and crate-010 (the errors of AUTHENTICATE, GETSCRIPT, STARTTLS and the raw passthrough before their command type, `ManagesieveCommandError`'s inherent impl under it, `QUOTED_MAX` under the imports).

Not in scope: ruling 4 (session companions keep their names, nothing to do), memchr (no hand-rolled scan here), a split of src/session.rs (io-smtp task 13 is not a family ruling).

## Consumers

himalaya src/sieve/host.rs and src/sieve/outcome.rs (`client::ManagesieveClientError` to `client::error::ManagesieveClientError`); sirup src/session.rs (`client::ManagesieveClientStd` to `client::std::ManagesieveClientStd`, `client::ManagesieveClientStdConnectOptions` to `client::connect::ManagesieveClientConnectOptions`) and src/repl.rs (`client::ManagesieveClientStd`).
