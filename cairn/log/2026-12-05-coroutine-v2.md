---
cairn: log
change: coroutine-v2
landed: 2026-12-05
---

# io-managesieve on io-free

Wave 1 of the family migration (io-free cairn/changes/family-migration, owner rulings of 2026-12-05), on the `coroutine-v2` branch. Every client coroutine is an `async fn` over the vocabulary `Managesieve` (reads, writes, connect, TLS upgrade; no tag request, ManageSieve having no tags). Responses are framed in the host's read buffer with the existing single-pass line scan, literals included; bytes past a response stay for the next exchange, and whole lines read before a command is written are skipped, a BYE but excepted; `MAX_RESPONSE` is reached inclusively. The session splits into connect and start, its options carrying ALPN and the io-free `NetProfile`; greeting and STARTTLS refuse bytes past their response themselves; STARTTLS over a local socket is `StartTlsOverUnix`. AUTHENTICATE drives io-sasl unchanged. `ManagesieveClient`/`ManagesieveClientAsync` keep their `run`, `ManagesieveClientStd` runs on pimalaya-stream's `NetHost` with a 60 s read deadline and is built by `connect` only; the TLS features are gone, the application picks its provider on pimalaya-stream.

Capabilities moved: coroutines (added "Vocabulary and bounds"; modified "Coroutine contract", "Base exchanges", "Incremental reading", "Error shape", "Documented exchanges"; removed "Standard yield", "State naming", "Argument hand-off"), commands (added "Stale lines", "Bytes past a response"; modified "Injection refusal"), authentication (modified "Credentials in memory"; removed "Terminal state"), session (added "Network profile and ALPN"; modified "Composite session opener", "STARTTLS"), client (added "Read deadline"; modified "Command surface", "Blocking implementation", "End-to-end connect"), packaging (modified "Feature layers", "Dependencies"), testing (modified "Unit tests per coroutine", "Reading cost", "Fuzz targets").

Verified: 155 tests pass with all features (144 on master): 4 of master removed or renamed with their reasons in the delta, 15 added; the drain's three tests fail with the drain disabled. Clippy, rustdoc with broken links denied, every CI feature shape and `--no-default-features` clean; production code 5,751 to 4,997 lines. Ported by an agent, reviewed by the controller (diff of the exchange, test names against master, spec fold). Not run: fuzzing (no devShell), live tests.
