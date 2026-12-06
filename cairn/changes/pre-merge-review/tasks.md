---
cairn: tasks
change: pre-merge-review
---

- [x] Hand-written `Display`, `Error` and `From` for the 20 error enums; thiserror out of Cargo.toml and of the packaging spec
- [x] No message prints its source; `CancelFailed` prints the failure it followed, its cause returned by `source()`; the `Net` variants read `ManageSieve command failed` and `ManageSieve session failed`
- [x] `rfc5804::noop::tests::a_failed_read_says_each_level_once` and `rfc5804::authenticate::tests::an_unanswered_cancellation_says_each_level_once`, both failing on the code before this change (the first level read `ManageSieve NOOP failed: ManageSieve network request failed`, the cancellation repeated its cause)
- [x] `scram_refuses_an_exchange_that_ended_before_it_verified_anything` looks for `server signature` along the chain rather than in the top message
- [x] `managesieve_send` traces a command's first line only; tests/logs.rs `neither_a_script_nor_a_password_is_logged`, failing on the code before this change with the PUTSCRIPT script in a trace line
- [x] io-proxy pinned in `[patch.crates-io]`; Cargo.lock on io-free 45a7cce, io-proxy 14c92a2 and pimalaya-stream 0f0ab49, fuzz/Cargo.lock on io-free 45a7cce; fuzz `read` target matching `ManagesieveYield::Net`
- [x] CONTRIBUTING.md deviations rewritten; CHANGELOG `[Unreleased]` in past tense, churn folded
- [x] Spec folded (coroutines "Error shape" modified, "Command trace" added; packaging "Dependencies" modified), log written
