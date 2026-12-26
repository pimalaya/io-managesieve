---
cairn: log
change: review-fixes
landed: 2026-12-05
---

# Fixes from the fresh review of the io-free port

A fresh review of the `coroutine-v2` port proved six findings with failing tests; the controller confirmed them and decided the fixes, which land on the same branch. ManageSieve has no tags, so each one was a way for a response to answer the wrong command or for a command to run on a stream left mid-response. `ManagesieveClientError::is_connection_lost` tells the errors leaving the stream out of step, and `ManagesieveClientStd` refuses every command after one with `ConnectionLost`, unwritten; the trait asks the same of an application's own `run`. An AUTHENTICATE cancellation not written or not read whole is `CancelFailed`. The stale-line skip runs before each AUTHENTICATE client response and before the `"*"`, a BYE already read ends a command or the exchange unwritten, a server-first mechanism (CRAM-MD5) refuses an OK before its challenge, and `MAX_RESPONSE` holds however the reads split a response. The docs name the STARTTLS upgrade path (tested on a scripted client), the AUTHENTICATE example reads the greeting first, every example reads into a buffer limited to twice `MAX_RESPONSE`, the command modules state the stream they need again, and the read deadline is documented as bounding reads only. Two weak tests were strengthened.

Capabilities moved: commands (modified "Stale lines"), coroutines (modified "Incremental reading", "Documented exchanges"), authentication (modified "Server-first mechanisms", "Cancellation"), client (added "Connection lost", "Upgrade after STARTTLS"; modified "Blocking implementation", "Read deadline").

Verified: every fix's regression test failed on the code before it (2026-12-05); 167 tests pass with all features (155 before: 12 unit tests added, 1 exchange test replaced by a unit test, 1 doc test added). Clippy, rustdoc with broken links denied, fmt, every CI feature shape and `--no-default-features` clean; the fuzz package type-checks. Left for the owner, in the change's tasks.md: the TLS handshake and writes unbounded by the read deadline (pimalaya-stream's `NetHost`), the trait pair behind `std`, `InvalidChallenge` left unanswered, and the entries carried from coroutine-v2. Not run: fuzzing, live tests.
