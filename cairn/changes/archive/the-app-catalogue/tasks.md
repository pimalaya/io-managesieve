---
cairn: tasks
change: the-app-catalogue
---

- [x] io-free master's current paths and named `*Params` in the crate, its doc examples, the example and the fuzz targets
- [x] `ManagesieveRun` and `ManagesieveRunAsync` from `run_traits!`, `ManagesieveRunIo`, `ManagesieveSession` and its `guard`
- [x] `managesieve_session_open` on the catalogue: the SCRAM nonce from `RandomBytes`, the stream closed on a failed opening
- [x] The std client, the connect preparation, the client traits, `IO`, `HANDLE` and three error variants removed; `Random` added
- [x] Features `connect` and `std` removed, pimalaya-stream, rand and tokio dropped, io-free-hosts a dev-dependency
- [x] Tests on test catalogues (scripted net and random modules), the session example on io-free-hosts
- [x] README, src/lib.rs header, CONTRIBUTING, CHANGELOG, spec folded, log written
- [x] Gate: fmt, clippy on all targets with warnings denied (all features, default, none, `client`, `client,url`), tests on those five sets, rustdoc with warnings denied, the layout guard
