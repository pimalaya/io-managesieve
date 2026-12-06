---
cairn: log
change: pre-merge-review
landed: 2026-12-06
---

# Pre-merge review

The fixes the 2026-12-06 coherence review of the io-* family asked of this crate before `coroutine-v2` merges, under the owner's rulings of the same day. Every error is written by hand, thiserror gone from Cargo.toml, and each message says its own level once: the command and SASL variants no longer print their source, `CancelFailed` prints the failure it followed and returns its cause through `source()` alone, and the two `Net` variants read `ManageSieve command failed` and `ManageSieve session failed` rather than repeating the network error. `managesieve_send` traces the first line of a command and counts the rest, PUTSCRIPT and CHECKSCRIPT having traced their script whole. io-proxy is pinned on its `coroutine-v2` branch beside io-free and pimalaya-stream, the lockfiles moved to the pushed heads, and the fuzz `read` target matches the `Net` group of the vocabulary again. CONTRIBUTING.md drops the deviations from io-imap and io-smtp that no longer are, and the CHANGELOG `[Unreleased]` items open in the past tense with the read-timeout churn folded.

Capabilities moved: coroutines ("Error shape" modified, "Command trace" added), packaging ("Dependencies" modified).

Verified: `rfc5804::noop::tests::a_failed_read_says_each_level_once`, `rfc5804::authenticate::tests::an_unanswered_cancellation_says_each_level_once` and tests/logs.rs `neither_a_script_nor_a_password_is_logged` added, each failing on the code before this change; `scram_refuses_an_exchange_that_ended_before_it_verified_anything` reads the chain; every other test kept. `cargo fmt --check`, `cargo test --all-features --locked`, clippy with `-D warnings` on all targets and features, `cargo doc` with broken links denied, `cargo build --no-default-features --features client`, cargo-deny, the CI feature matrix and `cargo check --locked` of the fuzz package.
