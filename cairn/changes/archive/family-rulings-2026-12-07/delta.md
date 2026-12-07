---
cairn: delta
change: family-rulings-2026-12-07
---

## ADDED Requirements

- testing.md, "Test layout": src/ holds only the unit tests of private items, every public-API test lives in tests/, no item made public for a test.
- packaging.md, "Layout guard": module headers, crate-004 import order and crate-010 item order, as .github/scripts/check-rust-layout.sh checks them.

## MODIFIED Requirements

- client.md: the module split (client.rs, client/error.rs, client/connect.rs, client/std.rs) with one public path per item; the connect options are `ManagesieveClientConnectOptions`, their `prepare` holding the checks every runtime shares and the SCRAM nonce; the profile check fails in `prepare`.
- packaging.md, "Feature layers": a `connect` feature (pimalaya-stream `std`, `rand`, `url`), `std` implying it and pulling `net`; "Layout": the client split and no `pub use`.
- testing.md, "Unit tests per coroutine", "Wire-level tests", "Whole exchanges", "The scripted host": the tests and the scripted host live in tests/.

## REMOVED Requirements

None.
