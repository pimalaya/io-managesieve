---
cairn: tasks
change: family-alignment
---

- [x] `Managesieve` embeds io-free's network group; every doc example, test pump and example matches `ManagesieveYield::Net(NetYield::..)`, the tokio example answering `Close`
- [x] `ManagesieveClientStd::pump` answers the group with `NetHost::answer`; `connect` calls `set_read_timeout`; the `read_timeout` field and the `timeout.or(read_timeout)` rewrite go
- [x] `ManagesieveClientError::ProfileUnsupported`, refused in `connect` before the ALPN check and any socket; `client::tests::a_profile_other_than_the_default_fails_the_connect_unopened`
- [x] `client::tests::a_connected_client_closes_its_stream_through_run`: the std client answers a `NetClose` asked through `run`
- [x] The `client` module under the `client` feature, the std items gated on `std`, the client tests on `std`; the `run` docs of both traits on the read deadline
- [x] The script commands renamed and borrowing (`noop`, `have_space` and `raw` borrow too); tests/exchange.rs and examples/std_client_full.rs follow
- [x] The scripted host: `ReadForever` added, used by `rfc5804::greeting::tests::an_endless_greeting_returns_a_too_large_error`
- [x] README, CONTRIBUTING, lib.rs and CHANGELOG
