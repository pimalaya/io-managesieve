---
cairn: log
change: two-level-tests
landed: 2026-12-14
---

# Two levels of tests, first pass

io-managesieve follows GUIDELINES tests-002 and the owner rulings of 2026-12-14 (io-free cairn/changes/family-two-level-tests) for every row no open question holds. The change stays active: the rows bound to questions 2 to 6 of its proposal, and the Stalwart gaps, are left for the owner.

Production: src/utils.rs loses the `test` arm of its seven `#[cfg(any(feature = "client", test))]`, so a build without `client` compiles none of the client-only renderers; their two unit tests gate on `client`. `run_traits!`, `app!` and `net_group` are imported and named bare. No behaviour changes.

Unit tests moved to src/: the 13 response-parser tests (src/rfc5804/response.rs, compiled with no feature), 4 capability-parser tests, 4 URL-table and default-port tests, the `Debug` of the AUTHENTICATE command, and the connection-lost rule and error chains of src/client/error.rs, now over constructed errors, with two rows added (a NO to AUTHENTICATE keeps the connection, a SCRAM server signature that does not verify loses it). tests/response.rs is gone.

Hand driven: the RFC 7677 SCRAM-SHA-256 exchange and the success refused before the server was verified moved from the fake catalogue of tests/exchange.rs to tests/mechanisms.rs on the hand driver; tests/logs.rs drives AUTHENTICATE, PUTSCRIPT and CHECKSCRIPT by hand under its capturing logger, with no catalogue.

Deleted as duplicates (7): four of tests/exchange.rs and three of tests/client.rs, each covering test named in the change's tasks.md; two Display assertions were folded into their covering tests first.

Left: tests/client.rs (15 tests: 12 session-policy rows, the failing random draw, a run dropped mid-command, the async catalogue) and tests/exchange.rs (the whole lifecycle) still run on the scripted net and random modules, the fakes staying with them.

Tests: 161 with all features (unit 35, client 15, commands 69, drip 3, exchange 1, logs 1, mechanisms 25, session 12) and 18 doctests (1 ignored), from 168; 157 with the defaults, from 162.

Capabilities moved: testing.
