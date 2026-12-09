---
cairn: log
change: scram-nonce-drawn-by-the-coroutine
landed: 2026-12-09
---

# The AUTHENTICATE coroutine draws a SCRAM client nonce left empty

Owner ruling of 2026-12-09, landed the same way in io-imap and io-smtp: the coroutine running SCRAM draws a client nonce left empty from the host's random bytes, where the `managesieve_session_open` command drew it before connecting and the `managesieve_authenticate` command and the hand-pumped coroutine failed with the mechanism's `InvalidNonce`.

`rfc5804::authenticate::managesieve_authenticate` asks 18 bytes with io-free's `RandomBytes` for SCRAM-SHA-1, SCRAM-SHA-256 and SCRAM-SHA-512 credentials whose nonce is empty, and writes them in standard base64 (24 characters) before the mechanism starts; a nonce given is sent untouched. `ManagesieveAuthenticateError::Random(RandomError)` is added and tells no lost connection; `ManagesieveClientError::Random` and its `From<RandomError>` (unreleased) are gone, with the drawing of the client module and its `NONCE_LEN`. `coroutine::ManagesieveAuthenticateIo` (`ManagesieveIo` and `RandomIo`) bounds the coroutine, `ManagesieveSessionIo` builds on it, `coroutine::Managesieve` holds `Random(RandomBytes)`; `client::ManagesieveRunIo` keeps asking `NetIo` and `RandomIo`, now for the coroutine's sake. The session opening draws once greeted rather than before connecting, so a failing random module fails it after the connection, its stream closed.

Encoding: kept at 18 bytes in base64, the one io-imap and io-smtp now use too, over the std clients' 24 rand alphanumerics: 144 bits against about 143, no rejection sampling over random bytes.

Tests: tests/mechanisms.rs `an_empty_scram_nonce_is_drawn_from_the_host` (each SCRAM profile on a hand-pumped host) and tests/client.rs `authenticate_draws_an_empty_scram_nonce_from_the_random_module` fail against the code before (`InvalidNonce`); tests/client.rs `a_random_module_failing_writes_no_authenticate` replaces `a_random_module_failing_opens_no_connection`, and the error-classing test builds `Authenticate(Random)`. `Scripted` answers `Random` with the bytes 0, 1, 2 and so on; the session doc example names the arm.

Capabilities moved: authentication ("A SCRAM client nonce left empty is drawn" added), client ("Session opening on a catalogue", "Client error", "Connection lost", "Extension traits" modified, a scenario added), coroutines ("Vocabulary and bounds" modified), packaging ("SASL features" modified), testing ("The scripted host" modified).

Verified against io-free 09fc536 and io-free-hosts fe5300a by path, which the live tests and the examples on io-free-hosts' net module follow (a configuration holding the shared `Arc<NetView>`, no leaked view): `cargo test --all-features`, clippy with `-D warnings` on all targets with all features and on the lib with the default set, none, `client`, `client,scram`, `client,cram-md5`; `cargo doc` with warnings denied; `cargo fmt --check`; the fuzz targets checked.
