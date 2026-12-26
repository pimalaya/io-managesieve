---
cairn: tasks
change: family-rulings-2026-12-07
---

- [x] Baseline: 185 tests pass (154 unit, 13 integration, 18 doc), clippy clean, guard 49 hits
- [x] Ruling 3: src/client.rs split into client/error.rs, client/connect.rs (`connect` feature, `prepare`) and client/std.rs; re-exports and the `default_alpn`/`default_port` duplicates removed
- [x] Ruling 2: `ManagesieveClientStdConnectOptions` renamed `ManagesieveClientConnectOptions` in the code, examples, tests, docs and cairn/spec
- [x] Ruling 1: scripted host to tests/scripted/mod.rs, public-API tests to tests/, 185 tests after (12 unit, 155 integration, 18 doc), every name kept
- [x] Ruling 5: headers, import and item order; the guard exits 0
- [x] Spec folded (client, testing, packaging), CHANGELOG, log
