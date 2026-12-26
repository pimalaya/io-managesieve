---
cairn: log
change: family-alignment
landed: 2026-12-06
---

# One API shape across the socket crates

The owner's rulings of 2026-12-06 on io-free's change family-alignment, applied with io-imap and io-smtp so the three socket crates take one shape. `Managesieve` embeds io-free's whole network group, `ManagesieveYield::Net(NetYield)` and `ManagesieveOutput::Net(NetOutput)` replacing the four request variants, so the std client answers every network request with pimalaya-stream's `NetHost::answer`, and a `NetClose` asked through `run` reaches the host. The std client gives its host the read timeout with `NetHost::set_read_timeout`, its own `timeout.or(read_timeout)` rewrite gone, and both `run` docs say the coroutines read with no deadline of their own. `ManagesieveClientStd::connect` refuses session options naming a network profile other than 0 with `ManagesieveClientError::ProfileUnsupported` before any socket opens, its host holding profile 0 only. The client traits, their error, `IO` and `HANDLE` compile under the `client` feature without std; the std client stays under `std`. The script commands of the traits take their coroutines' Target_Verb names (`script_list`, `script_get`, `script_put`, `script_check`, `script_activate`, `script_delete`, `script_rename`), and every command borrows its arguments. The scripted host of the tests gains `ReadForever`, taking the shape io-imap's and io-smtp's take.

Capabilities moved: client ("Command surface", "Blocking implementation" and "Read deadline" modified; "Only the network profile the std client holds" added), packaging ("Feature layers" modified), coroutines ("Vocabulary and bounds" modified), testing ("The scripted host" added).

Verified: `client::tests::a_profile_other_than_the_default_fails_the_connect_unopened`, `client::tests::a_connected_client_closes_its_stream_through_run` and `rfc5804::greeting::tests::an_endless_greeting_returns_a_too_large_error` added; every test kept, tests/exchange.rs calling the renamed commands; `cargo fmt --check`, `cargo test --all-features`, clippy with `-D warnings` on all targets and features and on each feature of the CI matrix, `cargo doc` with broken links denied, and `cargo test` with no default features, `client`, `client,url` and `std`.
