---
cairn: change
id: coroutine-v2
status: landed
created: 2026-12-05
---

# The client on io-free

The family moves every protocol crate onto io-free, the I/O-free coroutine core where a coroutine is a plain `async fn` asking requests of a vocabulary its host answers (io-free cairn/changes/family-migration, owner rulings of 2026-12-05: a full port per crate, applications are io-free hosts, each crate keeps its std client behind a feature, every port carries the `XClient`/`XClientAsync` pair with `run`, git pins on the `coroutine-v2` branches, io-sasl unchanged). This change ports the client side of io-managesieve, copying io-imap's `coroutine-v2` port wherever ManageSieve asks the same question.

## What

- **Vocabulary.** `coroutine::Managesieve` holds the network reads, writes, connect and TLS upgrade; `ManagesieveIo` (reads and writes) and `ManagesieveSessionIo` (plus connect and upgrade) are the bounds a host's own vocabulary meets. ManageSieve has no tags, so there is no tag request. `ManagesieveCoroutine`, its state, its yield and `managesieve_try!` go.
- **The exchange.** `send::managesieve_send` writes a command then reads its response, `managesieve_response_read` reads one. Responses are framed in the host's read buffer a logical line at a time, literals included (`{n}`, `{n+}`), with the resumable `LineScan` of master: each byte is searched, lexed and copied once. The bytes past a response stay unread for the next exchange. The whole lines buffered before a command is written answer nothing and are skipped (io-imap's `drain`), but for a BYE, which the read takes as the completion. A response reaching `MAX_RESPONSE` unended fails at once.
- **Greeting and STARTTLS** refuse unread bytes past their response themselves (`Injection`), the bytes left unread; io-free's `tls_upgrade` refuses them again before the host sees the upgrade.
- **AUTHENTICATE** keeps one exchange for every io-sasl mechanism, unchanged in what it writes and refuses, the mechanisms resumed through io-sasl's `SaslCoroutine` as they were. The cancellation is io-imap's `auth_cancel`: write `"*"`, read the reply, give back the mechanism's error whatever happens.
- **Session.** `managesieve_session_open` runs `managesieve_session_connect` then `managesieve_session_start`, as io-imap's. The options carry the ALPN protocols and the io-free `NetProfile` the connection opens with. STARTTLS over a local socket fails with its own error.
- **Clients.** `ManagesieveClient` and `ManagesieveClientAsync` keep one `run` taking the coroutine future, plus `handle()`; `ManagesieveClientStd` runs on pimalaya-stream's `NetHost` with a 60 s read deadline by default and is built by `connect` only. The TLS features go: the application picks its provider on pimalaya-stream.
- **Tests** run on a scripted host (src/coroutine/script.rs); tests/drip.rs, tests/exchange.rs, tests/mechanisms.rs and the fuzz targets are ported.

## Not in this change

The active change local-server-testing keeps its scope unchanged: its integration tier would now drive `ManagesieveClientStd::connect` or the session coroutine over a `NetHost`, which changes nothing it records. Its MODIFIED "Whole exchanges" requirement is not touched here.
