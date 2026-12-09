---
cairn: tasks
change: scram-nonce-drawn-by-the-coroutine
---

- [x] Draw an empty nonce in `managesieve_authenticate`, `ManagesieveAuthenticateError::Random`, the command's drawing and `ManagesieveClientError::Random` removed
- [x] `ManagesieveAuthenticateIo`, `ManagesieveSessionIo` on it, `Random(RandomBytes)` in `Managesieve`
- [x] `Scripted` and the session doc example answer `Random`
- [x] Tests: the coroutine for each SCRAM profile and the `managesieve_authenticate` command, each failing against the code before; the session opening and a failing random module adapted
- [x] Docs, CHANGELOG, spec, log
