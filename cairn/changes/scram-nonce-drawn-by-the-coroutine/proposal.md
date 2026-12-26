---
cairn: change
id: scram-nonce-drawn-by-the-coroutine
status: landed
created: 2026-12-09
---

# The AUTHENTICATE coroutine draws a SCRAM client nonce left empty

## Why

The app-catalogue port drew a SCRAM client nonce left empty in the `managesieve_session_open` command, from the catalogue's random module, as the std client did. io-imap and io-smtp refused an empty nonce instead, and the `managesieve_authenticate` command and the coroutines run by hand failed on one with the mechanism's `InvalidNonce`: three behaviours for one protocol step.

Owner ruling of 2026-12-09: harmonise at the coroutine level, in io-imap, io-smtp and io-managesieve alike. The coroutine running SCRAM asks `RandomBytes` when it has no nonce, so every caller of it (the commands, a hand-pumped vocabulary, the session opening) gets a drawn nonce; the extension traits need `RandomIo` only because the coroutine asks it. The drawing moves from the command wrapper into the coroutine.

## What

- `managesieve_authenticate` draws 18 random bytes in standard base64 (24 characters) for SCRAM-SHA-1, SCRAM-SHA-256 and SCRAM-SHA-512 credentials left with an empty nonce, before anything is written; a nonce given is sent untouched. The encoding is the one the command drew with, kept for all three crates over the std clients' 24 rand alphanumerics: 144 bits against about 143, no rejection sampling over bytes.
- `ManagesieveAuthenticateError::Random(RandomError)`, nothing written, the connection kept. `ManagesieveClientError::Random` (unreleased) is gone: the failure reaches the client as `Authenticate(Random)` or `SessionOpen(Authenticate(Random))`.
- `coroutine::ManagesieveAuthenticateIo` (`ManagesieveIo` and `RandomIo`) bounds the coroutine, `ManagesieveSessionIo` builds on it, `coroutine::Managesieve` holds `Random(RandomBytes)`, whatever the features.
- The session opening no longer draws before connecting: a failing random module fails it once greeted, its stream closed.
