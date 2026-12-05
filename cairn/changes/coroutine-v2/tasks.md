---
cairn: tasks
change: coroutine-v2
---

## Snapshot of master

- [x] Master copied before any change; `cargo test --all-features -- --list`: 144 tests (114 unit, 3 drip, 8 exchange, 2 mechanisms, 17 doc tests), clippy clean

## Port

- [x] `coroutine::Managesieve`, `ManagesieveIo`, `ManagesieveSessionIo`; the scripted test host src/coroutine/script.rs
- [x] `send`: `managesieve_send`, `managesieve_response_read`, the shared line reader on `LineScan`, the drain of stale lines, `MAX_RESPONSE` inclusive; `LineBuffer` removed
- [x] Greeting and STARTTLS refusing unread bytes themselves
- [x] The sixteen command modules as `async fn`, their doc examples on a `Pump`
- [x] AUTHENTICATE on the shared line reader, the cancellation as io-imap's `auth_cancel`
- [x] Session split into connect and start, options with `alpn` and `profile`, `StartTlsOverUnix`, `Net`
- [x] `ManagesieveClient`/`ManagesieveClientAsync` with `run` and `handle`, `ManagesieveClientStd` on `NetHost`, `read_timeout` 60 s, `AlpnConflict`; `new`, `set_stream`, `ManagesieveStream` and the TLS features removed
- [x] tests/drip.rs, tests/exchange.rs, tests/mechanisms.rs, the `read` fuzz target and the examples ported; the fuzz package type-checks (no fuzz run: the `fuzz` devShell is still not exposed by the flake)
- [x] README, CONTRIBUTING, CI step names, CHANGELOG
- [ ] Fold the delta into cairn/spec (coroutines, commands, authentication, session, client, packaging, testing), write the log, set this change landed: left to the controller
- [ ] A `fuzz` run of `read` and `parse` against the new readers

## Tests of master not kept as they were

Each test of master is kept under its name unless listed here.

### Removed

- `rfc5804::authenticate::tests::resuming_after_a_cancelled_exchange_returns_completed_error` and `resuming_after_success_returns_completed_error`: a coroutine is a future, consumed once complete, so `Completed` is gone with what they tested; the first half of each is `an_extra_challenge_cancels_the_exchange_and_reports_the_mechanism` and `initial_response_success_returns_ok`.

### Renamed

- `rfc5804::authenticate::tests::resuming_after_an_unsupported_mechanism_returns_completed_error` → `an_unsupported_mechanism_fails_before_writing`: its first half, the refusal by name before any write, stays; the resume after it cannot happen.
- tests/exchange.rs `a_caller_upgrading_by_hand_swaps_the_stream_between_commands` → `starttls_and_unauthenticate_run_on_the_connected_session`: `new(stream)` and `set_stream` are gone, a client is built by `connect`; the STARTTLS and UNAUTHENTICATE commands and the protocol constants it checked are checked on a connected client.

### Changed in shape, same name

- Every coroutine test runs on the scripted host instead of resuming by hand; the errors lost `PartialEq`, so `assert_eq!` on an error became `matches!`.
- `send::tests::a_response_that_never_ends_returns_a_too_large_error` feeds `MAX_RESPONSE` bytes, not one more: the bound is reached inclusively, without asking a further read. `data_lines_that_never_end_return_a_too_large_error` feeds the ninth line up to the bound, for the same reason.
- `send::tests::reads_a_response_arriving_in_pieces_and_keeps_what_follows` checks the bytes left unread in the host's buffer instead of `trailing`; the injection tests of the greeting and STARTTLS check the bytes stay unread.
- `session::tests::*` script the connect, the reads, the writes and the TLS upgrade; `every_mechanism_disclosing_a_credential_is_refused_over_cleartext` fails the ANONYMOUS write to show the session wrote rather than refusing.
- tests/exchange.rs connects through `ManagesieveClientStd::connect` without a proxy, the greeting read by the session.

### Added

- `send::tests::bytes_past_the_response_are_left_for_the_next_exchange`, `a_stale_completion_ends_no_command`, `a_bye_read_before_the_command_ends_it`, `a_failed_read_returns_the_host_error`
- `rfc5804::starttls::tests::an_ok_read_before_its_command_is_not_its_answer`, `rfc5804::authenticate::tests::a_line_read_before_the_command_answers_no_challenge`: with the stale-line skip disabled, these two and `a_stale_completion_ends_no_command` fail (checked on 2026-12-05); the BYE test passes either way, documenting the exception
- `rfc5804::authenticate::tests::an_unanswered_cancellation_returns_the_mechanism_error`
- `session::tests::starttls_over_a_local_socket_fails_before_opening_a_socket`, `the_session_connects_with_its_profile_and_alpn`, `bytes_past_the_starttls_ok_refuse_the_upgrade`
- `client::tests::a_silent_server_fails_the_command_at_its_read_deadline`, `a_connected_client_runs_its_commands_on_the_opened_handle`, `the_async_commands_are_send`

## Left for the owner

- SASL LOGIN: after the username answered the first challenge, an OK before the password is accepted, io-sasl's LOGIN completing on `Done` in any state; master did the same. io-imap refuses the inline case (`completes_inline`); here LOGIN is never inline, so refusing it would be a new rule on the exchange.
- `from_url` errors carry the whole URL, userinfo included, where io-imap shows only scheme, host and port.

## Left for the owner, as on master

- SASL LOGIN accepts an OK after the username, before the password: io-sasl's LOGIN completes on `Done` in any state (io-imap guards it with `completes_inline`).
- `ManagesieveSessionTransport::from_url` errors print the whole URL, credentials included, where io-imap prints only scheme, host and port.
- No fuzz run: the flake exposes no `fuzz` devShell (the parser-hardening change's open task).
