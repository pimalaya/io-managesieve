---
cairn: change
id: pre-merge-review
status: landed
created: 2026-12-06
---

# Pre-merge review

## Why

The coherence review of the io-* family before `coroutine-v2` merges into its released version (scratchpad reports api.md, docs.md, seams.md and the merge report, 2026-12-06) found what this crate must fix first, and the owner ruled on 2026-12-06: errors are written by hand in every crate (GUIDELINES crate-008), no message prints the error it wraps (crate-009), request bodies are never logged, and every crate enabling pimalaya-stream's `net` pins io-proxy on its `coroutine-v2` branch, since pimalaya-stream's own pin does not reach dependents.

## What

- Every error enum is written by hand, with its own `core::fmt::Display` and `core::error::Error`, and `From` where `?` needs it; thiserror leaves Cargo.toml. Each message says its own level once: the 25 command and SASL variants printing their source (`"ManageSieve NOOP failed: {0}"`, authenticate.rs `CancelFailed` printing its cause twice) stop doing so, and the two `Net` variants stop repeating the network error's level (`ManageSieve command failed`, `ManageSieve session failed`).
- `managesieve_send` traces the first line of a command and counts the bytes after it: PUTSCRIPT and CHECKSCRIPT traced their script whole.
- Cargo.toml pins io-proxy on `coroutine-v2`, and the lockfiles move to the pushed heads of io-free, io-proxy and pimalaya-stream; the fuzz `read` target follows the `Net` group of the vocabulary it no longer compiled against.
- CONTRIBUTING.md drops the two deviations from io-imap and io-smtp that no longer are (STARTTLS trailing bytes, cleartext credentials), which named removed items.
- CHANGELOG `[Unreleased]` opens every item with a past-tense summary and folds the read-timeout churn into one entry.
