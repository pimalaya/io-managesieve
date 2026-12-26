---
cairn: tasks
change: review-fixes
---

## Fixes

Each fix started with a regression test in the repository, run on the code before the fix and seen failing there (2026-12-05), ported from the reviewer's proof.

- [x] `ManagesieveClientError::is_connection_lost` and `ConnectionLost`; `ManagesieveClientStd` refuses every command after a lost connection; the trait documents the duty of an application's `run` (proofs `review_a_timed_out_response_answers_the_next_command`, `review_a_malformed_line_fails_every_later_command`)
- [x] `ManagesieveAuthenticateError::CancelFailed` for a cancellation not written or not read whole
- [x] AUTHENTICATE: the stale lines skipped before each client response and before the `"*"`; a server-first mechanism refusing an OK before its challenge (proofs `review_a_completion_buffered_with_a_challenge_ends_the_exchange`, `review_cram_md5_accepts_an_ok_before_its_challenge`)
- [x] A BYE read before a command, or before an AUTHENTICATE client response, ends it unwritten (proof `review_a_bye_read_before_the_command_is_hidden_by_a_failed_write`)
- [x] `MAX_RESPONSE` independent of the split: a completion ending past it fails (proof `review_the_response_bound_depends_on_the_split`)
- [x] `starttls()` names the upgrade path, shown in the client module docs and tested; the AUTHENTICATE example reads the greeting first; every example and doc test reads into a buffer limited to `2 * MAX_RESPONSE`; the command modules state the stream they need, as master did
- [x] `read_timeout` docs and CHANGELOG say it bounds reads only
- [x] The two weak tests strengthened
- [x] CHANGELOG; spec folded (commands, coroutines, authentication, client); log written; change landed

## Tests

### Changed, same name

- `send::tests::a_bye_read_before_the_command_ends_it` pinned the write of the command after a BYE; it now asserts the BYE ends the command with no write (the port of the BYE proof; failed on the old code).
- `rfc5804::authenticate::tests::a_read_carrying_more_than_one_line_is_drained_before_asking_for_another` pinned the wrong behaviour, an OK buffered with the empty challenge ending the exchange; it now asserts that OK is skipped and the NO sent after the client response ends it (failed on the old code).
- `rfc5804::authenticate::tests::an_unanswered_cancellation_returns_the_mechanism_error` asserts `CancelFailed` carrying the mechanism's error and `Eof`, where it asserted the mechanism's error alone.
- `client::tests::a_connected_client_runs_its_commands_on_the_opened_handle` also opens a session on a host already holding a connection, so the session's handle is `Handle(1)`; with the handle store removed from the session opening, it fails (checked on 2026-12-05). The opening moved into the private `ManagesieveClientStd::session_open`, which `connect` calls, so the test reaches it on a host of its own.
- `session::tests::every_mechanism_disclosing_a_credential_is_refused_over_cleartext` scripts the exact ANONYMOUS command and the whole exchange, where a failure answered whatever request came.

### Removed

- tests/exchange.rs `starttls_and_unauthenticate_run_on_the_connected_session`: it sent UNAUTHENTICATE after a STARTTLS OK without upgrading, which no server accepts. `client::tests::starttls_upgrades_then_reads_the_capabilities_again` replaces it on a scripted client (a real upgrade needs a TLS server the tests do not have), with the protocol constants it checked.

### Added

- `send::tests::the_response_bound_does_not_depend_on_the_split` (failed on the old code)
- `rfc5804::authenticate::tests::a_completion_buffered_with_a_challenge_answers_no_client_response`, `cram_md5_refuses_an_ok_before_its_challenge`, `a_bye_read_before_a_client_response_ends_the_exchange`, `a_bye_read_before_the_command_ends_the_exchange` (all failed on the old code), `a_line_read_before_the_cancellation_is_not_its_reply` (fails with the skip before the `"*"` disabled)
- `client::tests::a_timed_out_response_answers_no_later_command`, `a_malformed_line_fails_no_later_command`, `an_unread_cancellation_reply_fails_every_later_command` (all failed on the old code: the next command was written), `a_refusal_read_whole_keeps_the_connection`, `the_connection_is_lost_mid_response_only`, `starttls_upgrades_then_reads_the_capabilities_again`
- The reviewer's `send::tests::review_a_malformed_line_fails_every_later_command` is ported as a client test: the command exchange is stateless and cannot know a later command follows a failed one, the host refusing it is the fix.
- src/coroutine/script.rs gains `Scripted`, a scripted stream whose buffer outlives one coroutine, which `run` and `script` now use, and which the client tests implement `ManagesieveClient` on.

## Left for the owner

- [x] The read deadline bounds neither the TLS handshake nor writes: a silent TLS peer blocks `connect`, and a peer not reading blocks a write, past `read_timeout` (reviewer proofs `review_a_silent_tls_peer_blocks_connect_past_the_read_deadline`, `review_a_peer_not_reading_blocks_a_write_past_the_read_deadline`). It lives in pimalaya-stream's `NetHost`; trigger: when `NetHost` bounds handshakes and writes, extend the "Read deadline" requirement and its docs, which say "reads" until then. Done on 2026-12-06 by connect-and-write-deadlines.
- The trait pair `ManagesieveClient`/`ManagesieveClientAsync` sits behind `std`, so an application implementing `run` on its own host pulls pimalaya-stream, rand and url; trigger: the next feature-layer pass, or the first application host asking for the traits alone.
- A challenge line that is not one string (`InvalidChallenge`) ends the exchange unanswered, as on master; it counts as a lost connection. Trigger: if the owner wants the session kept, route it through the `"*"` cancellation as `InvalidBase64` is.
- SASL LOGIN: after the username answered the first challenge, an OK before the password is accepted, io-sasl's LOGIN completing on `Done` in any state (as on master; the new server-first guard covers CRAM-MD5 only). Trigger: a ruling on refusing it here, as io-imap refuses the inline case (`completes_inline`).
- [x] `ManagesieveSessionTransport::from_url` errors print the whole URL, credentials included, where io-imap prints only scheme, host and port. Trigger: the next session or URL change. Done on 2026-12-06 by url-errors-without-credentials.
- No fuzz run: the flake exposes no `fuzz` devShell (the parser-hardening change's open task); the fuzz package type-checks. Trigger: when the devShell lands, run `read` and `parse` against the new readers.
