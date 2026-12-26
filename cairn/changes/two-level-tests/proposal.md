---
cairn: change
id: two-level-tests
status: active
created: 2026-12-14
---

# Two levels of tests

## Why

GUIDELINES tests-002 and the owner rulings 1 to 9 of 2026-12-14 (io-free cairn/changes/family-two-level-tests) leave a crate two levels: unit tests in src/ driving a coroutine by hand with no network, and integration tests in tests/ running the public API against real implementations (test accounts, a local container such as Stalwart, the OS with a real peer); a test installing a process-global instrument stays in tests/, alone in its binary, driven by hand; no test code in production; a session failure policy is a pure decision with a unit test.

This revision applies the correction of the family change: a helper that resumes a `Pump` and answers each yield in process is a hand driver, not a fake; only a module mounted in an `app!`/`app_async!` catalogue (or a peer on a socket) is a fake. The first version of the same day counted C 111, U 25, P 12, D 8, L 1 (157 tests). The letter of a row is its destination; the `Via` column says how it runs today (`-`, a hand driver with its file and size, or a fake). A test whose substance is a crate mapping or decision stays U or P even when it runs through a fake today. The questions the rulings answered are listed under "Answered by the rulings".

## Helpers in tests/

- tests/scripted/mod.rs (257 lines): `Step`, `Run`, `script`, `run`, `Script` and `Scripted`. `Scripted::pump` builds `Pump::<Managesieve, _, _>::new(coroutine, buffer)` and loops on `pump.resume()`, answering `ManagesieveYield::Net(ask)` through `Script::answer` (each `NetYield` checked against the next `Step`, writes compared byte for byte, reads filled with canned bytes, `Fail` answered with a `NetError`) and `ManagesieveYield::Random(len)` with the bytes 0, 1, 2 and so on (lines 224 to 230). HAND DRIVER. Lines 14 and 15 declare the two fake modules below, so every binary with `mod scripted;` compiles them; `Script::extend`, `Step::Close` and the `Close` arm of `describe` serve only the fakes.
- tests/scripted/net.rs (60 lines): `NetScripted` implements `app::Module` (`type Vocab = Net`), `Serve<Net, V>` and `ServeAsync<Net, V>`, and is mounted as `net: crate::scripted::net;` in the `io_free::app!` catalogues of tests/client.rs (`blocking`), tests/exchange.rs (`blocking`) and tests/logs.rs, and the `io_free::app_async!` catalogue of tests/client.rs (`futures`). FAKE.
- tests/scripted/random.rs (59 lines): `RandomScripted` implements `app::Module` (`type Vocab = RandomBytes`), `Serve<RandomBytes, V>` and `ServeAsync<RandomBytes, V>`, records `asked` and fails when `unavailable`; mounted as `random: crate::scripted::random;` in the same four catalogues. FAKE.
- tests/commands.rs `send::drive` (lines 198 to 221, 24 lines): pins `managesieve_response_read`, `Pump::<Managesieve, _, _>::new`, answers each `NetYield::Read` with the next slice. HAND DRIVER.
- tests/mechanisms.rs `command` (lines 88 to 105, 18 lines): one `pump.resume()` of `managesieve_authenticate`, returns the bytes of the first `NetYield::Write`. HAND DRIVER.
- tests/drip.rs `drip` (lines 162 to 196, 35 lines): `Pump::<Managesieve, _, _>::new`, answers writes with `Ok(())` and reads with the next canned piece, counts the bytes `CountingAllocator` (lines 46 to 75, the `#[global_allocator]`) saw. HAND DRIVER under a global instrument.
- tests/logs.rs `Capturing` (lines 235 to 248): the `log::set_logger` instrument; the test runs `App` (lines 230 to 233, `io_free::app!` over the two fakes). Instrument, driven through the FAKE.
- tests/client.rs `open`, `fresh`, `localhost`, `tcp`, `plain`, `inline`, `block_on` (lines 876 to 935) and the catalogues `blocking` and `futures` (lines 53 to 65): glue of the fake catalogues.
- tests/exchange.rs `serve` (lines 377 to 407, 31 lines) and the catalogue `blocking` (lines 42 to 47): glue of the fake catalogue.

## Counts

157 tests in tests/ with all features (the `scram`, `cram-md5` and `url` gates included), eight binaries.

| Cat | client | commands | drip | exchange | logs | mechanisms | response | session | Total |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| D | 4 | 0 | 0 | 4 | 0 | 0 | 0 | 0 | 8 |
| U | 2 | 4 | 0 | 0 | 0 | 1 | 13 | 4 | 24 |
| H | 0 | 69 | 0 | 0 | 0 | 23 | 0 | 12 | 104 |
| F | 2 | 0 | 0 | 3 | 0 | 0 | 0 | 0 | 5 |
| C | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| O | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| P | 12 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 12 |
| G | 0 | 0 | 3 | 0 | 1 | 0 | 0 | 0 | 4 |
| I | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| K | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Total | 20 | 73 | 3 | 7 | 1 | 24 | 13 | 16 | 157 |
| Through a fake today | 19 | 0 | 0 | 7 | 1 | 0 | 0 | 0 | 27 |

The 27 rows running through a fake: client.rs 12 P, 4 D, 2 F and 1 U; exchange.rs 4 D and 3 F; logs.rs 1 G. Through a hand driver today: 104 H and 3 G (drip.rs). Through nothing (pure): 23 U.

src/ holds 11 pure unit tests (all in src/utils.rs, the lexer and the string renderers); the doctests (18 with all features by the 2026-12-13 log) are not rows.

First version, for the record: C 111, U 25, P 12, D 8, L 1, B 0, K 0.

## Integration tests today

None. No test reaches a real server: every catalogue test runs on the fake net and random modules, and .github/workflows/tests.yml runs `cargo test` on five feature shapes (no default features; `client`; `client,url`; default; all features) with no container job. Stalwart speaks ManageSieve; io-imap and io-smtp already boot it with tests/stalwart.sh and run `cargo test --test stalwart -- --ignored` in a `stalwart-tests` CI job, the pattern the gaps below reuse.

## Classification

"By hand" means the coroutine pumped with `Pump::<Managesieve, _, _>`, each request matched in the test, writes compared byte for byte, reads answered with the peer's bytes, failures answered with a `NetError` or `RandomError`. H rows use tests/scripted/mod.rs (257 lines) unless the Target names a local helper; where they go is the family Q6 (question 1).

### tests/commands.rs (73)

69 H rows on `script`/`run` of tests/scripted/mod.rs, one on the local `send::drive` (24 lines); 4 U.

| Test | Cat | Via | Reason | Target |
| --- | --- | --- | --- | --- |
| send::writes_the_command_then_reads_its_response | H | hand driver: tests/scripted/mod.rs `run` (257 lines) | Pins the bytes `managesieve_send` writes and the response it reads. | `managesieve_send`, write then OK |
| send::reads_a_response_arriving_in_pieces_and_keeps_what_follows | H | hand driver: tests/scripted/mod.rs `run` (257 lines) | Split reads and the bytes left after the response. | `managesieve_response_read`, two reads |
| send::eof_returns_eof_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | EOF before a completion. | `managesieve_response_read`, empty read |
| send::a_response_that_never_ends_returns_a_too_large_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | Response bound on an endless line. | `managesieve_response_read`, `MAX_RESPONSE` bytes |
| send::data_lines_that_never_end_return_a_too_large_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | Response bound on endless data lines. | `managesieve_response_read`, nine literal reads |
| send::a_malformed_response_returns_a_parse_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | A line that does not lex fails the command. | `managesieve_response_read`, `MAYBE` read |
| send::bytes_past_the_response_are_left_for_the_next_exchange | H | hand driver: tests/scripted/mod.rs `run` (257 lines) | Unread bytes stay in the buffer. | `managesieve_send`, two responses in one read |
| send::a_stale_completion_ends_no_command | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | A completion read before the command answers nothing. | two `managesieve_send`, stale completion |
| send::a_bye_read_before_the_command_ends_it | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | A buffered BYE ends the command unwritten. | two `managesieve_send`, buffered BYE |
| send::the_response_bound_does_not_depend_on_the_split | H | hand driver: tests/commands.rs `send::drive` (24 lines) | The bound holds in one or two reads. | `managesieve_response_read`, 9 MiB response in one and two reads |
| send::a_failed_read_returns_the_host_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | A host read failure reaches the caller. | `managesieve_send`, read failed `Interrupted` |
| greeting::success_returns_the_capabilities | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | Greeting parsed into capabilities. | `managesieve_greeting_get`, OK |
| greeting::rejected_returns_rejected_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | A BYE greeting is a rejection. | `managesieve_greeting_get`, BYE |
| greeting::trailing_bytes_return_injection_error | H | hand driver: tests/scripted/mod.rs `run` (257 lines) | Bytes past the greeting refuse it and stay unread. | `managesieve_greeting_get`, OK plus `NOOP` |
| greeting::eof_returns_eof_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | EOF before the greeting ends. | `managesieve_greeting_get`, empty read |
| greeting::an_endless_greeting_returns_a_too_large_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | Bound on an endless greeting. | `managesieve_greeting_get`, `ReadForever` |
| capability::reads_every_capability_the_specification_defines | U | - | Parses a response then `ManagesieveCapabilities::parse`, no I/O. | src/rfc5804/capability.rs, `ManagesieveCapabilities::parse` |
| capability::answers_nothing_for_what_the_server_left_out | U | - | Accessors of an empty set. | src/rfc5804/capability.rs, accessors on `Default` |
| capability::skips_a_line_opening_on_something_other_than_a_name | U | - | Parse skips a non-string line. | src/rfc5804/capability.rs, `ManagesieveCapabilities::parse` |
| capability::ignores_a_maxredirects_that_is_not_a_number | U | - | `max_redirects` on a non-number. | src/rfc5804/capability.rs, `max_redirects` |
| capability::success_returns_the_capabilities | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | CAPABILITY bytes and parsed reply. | `managesieve_capability_get`, OK |
| capability::rejection_returns_rejected_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | A NO to CAPABILITY. | `managesieve_capability_get`, NO |
| capability::eof_returns_eof_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | EOF after CAPABILITY. | `managesieve_capability_get`, empty read |
| starttls::success_returns_ok | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | STARTTLS bytes and OK. | `managesieve_start_tls`, OK |
| starttls::rejected_returns_rejected_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | A NO to STARTTLS. | `managesieve_start_tls`, NO |
| starttls::trailing_bytes_refuse_the_upgrade | H | hand driver: tests/scripted/mod.rs `run` (257 lines) | Injected bytes past the OK refuse the upgrade. | `managesieve_start_tls`, OK plus `NOOP` |
| starttls::eof_returns_eof_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | EOF after STARTTLS. | `managesieve_start_tls`, empty read |
| starttls::an_ok_read_before_its_command_is_not_its_answer | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | A buffered OK is not STARTTLS's answer. | `managesieve_response_read` then `managesieve_start_tls`, buffered OK |
| logout::success_returns_ok | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | LOGOUT bytes and OK. | `managesieve_logout`, OK |
| logout::rejected_returns_rejected_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | A NO to LOGOUT. | `managesieve_logout`, NO |
| logout::eof_returns_eof_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | EOF after LOGOUT. | `managesieve_logout`, empty read |
| noop::success_returns_no_tag | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | NOOP bytes, no tag. | `managesieve_noop`, OK |
| noop::a_tagged_noop_returns_the_tag_the_server_echoed | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | The TAG response code echoed. | `managesieve_noop`, tagged OK |
| noop::rejected_returns_rejected_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | A NO to NOOP. | `managesieve_noop`, NO |
| noop::eof_returns_eof_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | EOF after NOOP. | `managesieve_noop`, empty read |
| noop::a_failed_read_says_each_level_once | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | The error chain of a failed read, each level once. | `managesieve_noop`, read failed `TimedOut` |
| unauthenticate::success_returns_ok | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | UNAUTHENTICATE bytes and OK. | `managesieve_unauthenticate`, OK |
| unauthenticate::rejected_returns_rejected_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | A NO to UNAUTHENTICATE. | `managesieve_unauthenticate`, NO |
| unauthenticate::eof_returns_eof_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | EOF after UNAUTHENTICATE. | `managesieve_unauthenticate`, empty read |
| havespace::success_returns_ok | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | HAVESPACE bytes and OK. | `managesieve_have_space`, OK |
| havespace::a_quota_returns_rejected_error_naming_the_limit | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | A QUOTA code read into the rejection. | `managesieve_have_space`, NO (QUOTA/MAXSIZE) |
| havespace::eof_returns_eof_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | EOF after HAVESPACE. | `managesieve_have_space`, empty read |
| listscripts::success_returns_the_scripts_and_marks_the_active_one | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | Script list and ACTIVE mark. | `managesieve_script_list`, OK with data |
| listscripts::no_script_returns_an_empty_list | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | Empty list. | `managesieve_script_list`, bare OK |
| listscripts::rejected_returns_rejected_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | A NO to LISTSCRIPTS. | `managesieve_script_list`, NO |
| listscripts::eof_returns_eof_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | EOF after LISTSCRIPTS. | `managesieve_script_list`, empty read |
| getscript::success_returns_the_script_bytes | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | Script literal returned whole. | `managesieve_script_get`, literal then OK |
| getscript::quotes_a_name_that_needs_a_literal | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | A name that cannot be quoted goes out literal. | `managesieve_script_get`, literal name written |
| getscript::missing_script_returns_missing_script_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | OK without data is a missing script. | `managesieve_script_get`, bare OK |
| getscript::rejected_returns_rejected_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | A NO to GETSCRIPT. | `managesieve_script_get`, NO (NONEXISTENT) |
| getscript::eof_returns_eof_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | EOF after GETSCRIPT. | `managesieve_script_get`, empty read |
| putscript::success_returns_no_warning | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | PUTSCRIPT bytes and OK. | `managesieve_script_put`, OK |
| putscript::success_with_warnings_returns_their_text | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | WARNINGS text returned. | `managesieve_script_put`, OK (WARNINGS) |
| putscript::a_syntax_error_returns_rejected_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | A NO carrying the error text. | `managesieve_script_put`, NO |
| putscript::eof_returns_eof_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | EOF after PUTSCRIPT. | `managesieve_script_put`, empty read |
| checkscript::success_returns_no_warning | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | CHECKSCRIPT bytes and OK. | `managesieve_script_check`, OK |
| checkscript::success_with_warnings_returns_their_text | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | WARNINGS text returned. | `managesieve_script_check`, OK (WARNINGS) |
| checkscript::a_syntax_error_returns_rejected_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | A NO carrying the error text. | `managesieve_script_check`, NO |
| checkscript::eof_returns_eof_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | EOF after CHECKSCRIPT. | `managesieve_script_check`, empty read |
| setactive::success_returns_ok | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | SETACTIVE bytes and OK. | `managesieve_script_activate`, OK |
| setactive::no_name_deactivates_through_the_empty_name | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | `None` writes the empty name. | `managesieve_script_activate`, `SETACTIVE ""` written |
| setactive::an_unknown_name_returns_rejected_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | A NO to SETACTIVE. | `managesieve_script_activate`, NO (NONEXISTENT) |
| setactive::eof_returns_eof_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | EOF after SETACTIVE. | `managesieve_script_activate`, empty read |
| deletescript::success_returns_ok | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | DELETESCRIPT bytes and OK. | `managesieve_script_delete`, OK |
| deletescript::deleting_the_active_script_returns_rejected_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | The ACTIVE code read into the rejection. | `managesieve_script_delete`, NO (ACTIVE) |
| deletescript::eof_returns_eof_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | EOF after DELETESCRIPT. | `managesieve_script_delete`, empty read |
| renamescript::success_returns_ok | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | RENAMESCRIPT bytes and OK. | `managesieve_script_rename`, OK |
| renamescript::a_taken_name_returns_rejected_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | A NO read into the rejection. | `managesieve_script_rename`, NO |
| renamescript::eof_returns_eof_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | EOF after RENAMESCRIPT. | `managesieve_script_rename`, empty read |
| raw::adds_the_crlf_the_caller_left_out | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | The CRLF appended. | `managesieve_raw`, bytes written |
| raw::keeps_the_crlf_the_caller_wrote | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | No CRLF doubled. | `managesieve_raw`, bytes written |
| raw::a_rejection_reaches_the_caller_as_a_response | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | A NO handed back as a response. | `managesieve_raw`, NO (ACTIVE) |
| raw::eof_returns_eof_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | EOF after the raw command. | `managesieve_raw`, empty read |

### tests/response.rs (13)

No helper, no I/O: every test calls `ManagesieveResponse::parse` or renders a response. U, target the `tests` module of src/rfc5804/response.rs (compiled with no feature, so the `--no-default-features` CI step keeps running them).

| Test | Cat | Via | Reason | Target |
| --- | --- | --- | --- | --- |
| response::parses_a_capability_response | U | - | Parser on a capability response. | `ManagesieveResponse::parse` |
| response::parses_a_listscripts_response_mixing_quoted_and_literal_names | U | - | Quoted and literal strings mixed. | `ManagesieveResponse::parse` |
| response::parses_a_rejection_and_its_response_code | U | - | Completion code parsed. | `ManagesieveResponse::parse` |
| response::reads_a_quota_detail_and_falls_back_to_the_level_above | U | - | QUOTA sub-codes. | `ManagesieveResponseCode` parsing |
| response::parses_a_response_code_carrying_a_literal_argument | U | - | Literal inside a response code. | `ManagesieveResponse::parse` |
| response::parses_a_multiline_rejection_text_sent_as_a_literal | U | - | Literal rejection text. | `ManagesieveResponse::parse` |
| response::renders_a_response_for_a_diagnostic_command | U | - | Display of a response. | `Display for ManagesieveResponse` |
| response::reports_an_incomplete_response | U | - | Incomplete input gives `None`. | `ManagesieveResponse::parse` |
| response::refuses_an_unknown_completion_status | U | - | Unknown status refused. | `ManagesieveResponse::parse` |
| response::refuses_an_unterminated_response_code | U | - | Unterminated code refused. | `ManagesieveResponse::parse` |
| response::keeps_malformed_utf8_readable_rather_than_failing | U | - | Lossy text kept. | `ManagesieveResponse::parse` |
| response::refuses_a_line_opening_on_a_parenthesis | U | - | Malformed line refused. | `ManagesieveResponse::parse` |
| response::renders_every_response_code_it_models | U | - | Display of every code. | `Display for ManagesieveResponseCode` |

### tests/mechanisms.rs (24)

21 H rows on `script`/`run` of tests/scripted/mod.rs, 2 on the local `command` (18 lines); 1 U.

| Test | Cat | Via | Reason | Target |
| --- | --- | --- | --- | --- |
| every_mechanism_goes_out_under_the_name_it_is_registered_with | H | hand driver: tests/mechanisms.rs `command` (18 lines) | The first write of each mechanism the build carries. | `managesieve_authenticate`, first write per `Sasl` |
| a_server_first_mechanism_sends_no_initial_response | H | hand driver: tests/mechanisms.rs `command` (18 lines) | LOGIN and CRAM-MD5 write the bare command. | `managesieve_authenticate`, first write |
| authenticate::initial_response_success_returns_ok | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | Inline initial response then OK. | `managesieve_authenticate`, PLAIN inline, OK |
| authenticate::plain_without_initial_response_answers_the_empty_challenge | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | Empty challenge answered. | `managesieve_authenticate`, `""` challenge |
| authenticate::a_read_carrying_more_than_one_line_is_drained_before_asking_for_another | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | Buffered lines consumed first. | `managesieve_authenticate`, challenge plus OK in one read |
| authenticate::a_completion_buffered_with_a_challenge_answers_no_client_response | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | A stale completion skipped. | `managesieve_authenticate`, LOGIN, challenge plus OK |
| authenticate::a_bye_read_before_a_client_response_ends_the_exchange | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | BYE ends the exchange unwritten. | `managesieve_authenticate`, buffered BYE |
| authenticate::a_bye_read_before_the_command_ends_the_exchange | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | BYE before the command. | `managesieve_response_read` then `managesieve_authenticate`, buffered BYE |
| authenticate::cram_md5_refuses_an_ok_before_its_challenge | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | Server-first OK refused (`cram-md5`). | `managesieve_authenticate`, CRAM-MD5, OK first |
| authenticate::an_ok_before_the_credentials_returns_unexpected_ok_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | OK before credentials. | `managesieve_authenticate`, PLAIN, OK first |
| authenticate::rejected_returns_rejected_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | NO to AUTHENTICATE. | `managesieve_authenticate`, NO (ENCRYPT-NEEDED) |
| authenticate::an_extra_challenge_cancels_the_exchange_and_reports_the_mechanism | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | Cancellation with `"*"`. | `managesieve_authenticate`, extra challenge, `"*"` written |
| authenticate::an_unanswered_cancellation_says_each_level_once | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | Error chain of a failed cancellation. | `managesieve_authenticate`, EOF after `"*"` |
| authenticate::an_unanswered_cancellation_returns_the_mechanism_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | Failure kept under the cancellation. | `managesieve_authenticate`, EOF after `"*"` |
| authenticate::a_line_read_before_the_cancellation_is_not_its_reply | H | hand driver: tests/scripted/mod.rs `run` (257 lines) | Stale line skipped. | `managesieve_authenticate`, buffered NO |
| authenticate::ensure_capabilities_reads_them_back | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | CAPABILITY after success. | `managesieve_authenticate`, `ensure_capabilities` |
| authenticate::a_malformed_challenge_returns_invalid_base64_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | Bad base64 challenge. | `managesieve_authenticate`, LOGIN, bad challenge |
| authenticate::a_final_answer_not_decoded_says_the_server_accepted | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | Bad base64 in the final SASL code. | `managesieve_authenticate`, OK with a SASL code that is not base64 |
| authenticate::a_wrong_server_signature_says_the_server_accepted | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | RFC 7677 exchange with a bad signature (`scram`). | `managesieve_authenticate`, SCRAM-SHA-256 |
| authenticate::eof_returns_eof_error | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | EOF after AUTHENTICATE. | `managesieve_authenticate`, empty read |
| authenticate::the_command_keeps_its_initial_response_out_of_debug | U | - | Debug of a struct, no I/O. | src/rfc5804/authenticate.rs, `Debug for ManagesieveAuthenticateCommand` |
| authenticate::an_unsupported_mechanism_fails_before_writing | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | GSSAPI refused before any request. | `managesieve_authenticate`, no step |
| authenticate::an_empty_scram_nonce_is_drawn_from_the_host | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | `Random` asked before the write, answered 0, 1, 2 by `Scripted::pump` (`scram`). | `managesieve_authenticate`, `ManagesieveYield::Random` answered |
| authenticate::a_line_read_before_the_command_answers_no_challenge | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | Stale line before the command. | `managesieve_response_read` then `managesieve_authenticate` |

### tests/session.rs (16)

12 H rows on `script`/`run` of tests/scripted/mod.rs; 4 U.

| Test | Cat | Via | Reason | Target |
| --- | --- | --- | --- | --- |
| session::tcp_transport_yields_tcp_connect_then_reads_the_greeting | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | Connect endpoint then greeting. | `managesieve_session_open`, TCP |
| session::unix_transport_yields_unix_connect | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | Unix endpoint. | `managesieve_session_open`, Unix |
| session::starttls_over_tls_fails_before_opening_a_socket | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | Refused with no request. | `managesieve_session_open`, no step |
| session::starttls_over_a_local_socket_fails_before_opening_a_socket | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | Refused with no request. | `managesieve_session_open`, no step |
| session::starttls_against_a_server_without_it_refuses_the_session | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | No STARTTLS capability refuses. | `managesieve_session_open` |
| session::starttls_reaches_the_upgrade_then_reads_the_new_capabilities | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | STARTTLS, upgrade, capabilities re-read. | `managesieve_session_open`, `TlsUpgrade` step |
| session::the_session_connects_with_its_profile_and_alpn | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | Profile and ALPN of the options asked. | `managesieve_session_open`, `ConnectWith` and `TlsUpgrade` |
| session::bytes_past_the_starttls_ok_refuse_the_upgrade | H | hand driver: tests/scripted/mod.rs `run` (257 lines) | Injection refuses before the upgrade. | `managesieve_session_open` |
| session::plain_over_cleartext_is_refused_and_allowed_on_demand | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | Cleartext auth refused, then allowed. | `managesieve_session_open` |
| session::every_mechanism_disclosing_a_credential_is_refused_over_cleartext | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | Every disclosing mechanism refused, ANONYMOUS passes. | `managesieve_session_open` |
| session::a_protected_transport_carries_plain_without_asking | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | A Unix transport sends PLAIN. | `managesieve_session_open`, Unix |
| session::a_scram_iteration_count_above_the_ceiling_fails_without_deriving | H | hand driver: tests/scripted/mod.rs `script` (257 lines) | Iteration ceiling before deriving (`scram`). | `managesieve_session_open`, SCRAM i=u32::MAX |
| session::urls_map_onto_transports | U | - | URL to transport, no I/O (`url`). | src/session.rs, `ManagesieveSessionTransport::from_url` |
| session::url_errors_show_scheme_host_and_port_only | U | - | Error Display hides credentials (`url`). | src/session.rs, `from_url` errors |
| session::an_ipv6_url_host_loses_its_brackets | U | - | IPv6 host unbracketed (`url`). | src/session.rs, `from_url` |
| session::the_default_port_ignores_the_scheme_and_alpn_stays_empty | U | - | Two pure functions. | src/session.rs, `default_port`, `default_alpn` |

### tests/drip.rs (3)

All G, driven by hand today through the local `drip` (35 lines) under the per-thread `CountingAllocator` (`#[global_allocator]`, 30 lines). They stay alone in their binary (ruling 9); no rewrite.

| Test | Cat | Via | Reason | Target |
| --- | --- | --- | --- | --- |
| a_dripped_response_costs_in_proportion_to_its_size | G | hand driver: tests/drip.rs `drip` (35 lines) | Byte-per-read LISTSCRIPTS, allocations follow the size. | Keep: `managesieve_script_list` |
| a_dripped_response_copies_a_literal_once | G | hand driver: tests/drip.rs `drip` (35 lines) | Literal dripped. | Keep: `managesieve_response_read` |
| a_dripped_challenge_copies_a_literal_once | G | hand driver: tests/drip.rs `drip` (35 lines) | Challenge literal dripped. | Keep: `managesieve_authenticate` |

### tests/logs.rs (1)

G, but driven through the fake today: `io_free::app!` over `crate::scripted::net` and `crate::scripted::random`. The trace lines it checks come from the coroutines (src/send.rs `trace!` of the bytes sent and read, src/rfc5804/putscript.rs and authenticate.rs `debug!`), so a hand drive produces them.

| Test | Cat | Via | Reason | Target |
| --- | --- | --- | --- | --- |
| neither_a_script_nor_a_password_is_logged | G | fake: tests/scripted/net.rs `NetScripted` in `app!` | Capturing `log::set_logger`; runs the catalogue only to reach the coroutines' lines. | Rewrite to hand drive in its own binary: `Scripted` (or a copied loop, family Q6) pumping `managesieve_authenticate` (PLAIN inline, OK), `managesieve_script_put` (OK) and `managesieve_script_check` (OK) on one buffer; same assertions |

### tests/exchange.rs (7)

All seven run on the fake catalogue `blocking::App` through `serve`.

| Test | Cat | Via | Reason | Target |
| --- | --- | --- | --- | --- |
| a_whole_script_lifecycle_runs_over_one_connection | F | fake: tests/scripted/net.rs `NetScripted` in `blocking::App` | Whole session through the catalogue; the bytes of each command are pinned by the H tests of commands.rs (havespace, putscript, listscripts, getscript, setactive, renamescript, deletescript, noop, logout). | Integration on Stalwart: open, AUTHENTICATE PLAIN, HAVESPACE, PUTSCRIPT, LISTSCRIPTS, GETSCRIPT, SETACTIVE on and off, RENAMESCRIPT, DELETESCRIPT, NOOP tagged, LOGOUT (gap 1) |
| a_rejection_carries_its_response_code_all_the_way_up | D | fake: tests/scripted/net.rs `NetScripted` in `blocking::App` | Covered by commands.rs deletescript::deleting_the_active_script_returns_rejected_error, checkscript::a_syntax_error_returns_rejected_error, raw::a_rejection_reaches_the_caller_as_a_response, and the Display chain by client.rs a_failed_command_names_itself_and_says_each_level_once (U). | Delete; the real NO (ACTIVE) is gap 3 |
| scram_runs_its_whole_exchange_and_verifies_the_server | F | fake: tests/scripted/net.rs `NetScripted` in `blocking::App` | The RFC 7677 section 3 success, which no H test replays whole (`scram`). | Rewrite by hand: `managesieve_authenticate`, SCRAM-SHA-256 vector, server-final in the SASL code, OK |
| scram_refuses_an_exchange_that_ended_before_it_verified_anything | F | fake: tests/scripted/net.rs `NetScripted` in `blocking::App` | OK with no server-final refused (`scram`). | Rewrite by hand: `managesieve_authenticate`, SCRAM-SHA-256, bare OK after client-first, error naming the server signature |
| an_unsupported_mechanism_is_named_rather_than_skipped | D | fake: tests/scripted/net.rs `NetScripted` in `blocking::App` | Covered by mechanisms.rs authenticate::an_unsupported_mechanism_fails_before_writing; fold its Display assertion there. | Delete |
| from_url::a_cleartext_session_opens_end_to_end_when_the_caller_allows_it | D | fake: tests/scripted/net.rs `NetScripted` in `blocking::App` | Covered by session.rs urls_map_onto_transports and plain_over_cleartext_is_refused_and_allowed_on_demand (`url`). | Delete |
| from_url::a_cleartext_session_refuses_to_send_the_password_by_default | D | fake: tests/scripted/net.rs `NetScripted` in `blocking::App` | Same two tests; the stream closed on refusal is the P extraction (`url`). | Delete |

### tests/client.rs (20)

19 tests run on the fake catalogues `blocking::App` and `futures::App` through `open`; `the_connection_is_lost_out_of_step_or_closed_only` builds errors and runs nothing. The session policy is already two pure pieces in src/: `ManagesieveClientError::is_connection_lost` (src/client/error.rs line 78) and `ManagesieveSession::guard` (src/client.rs lines 135 to 158, an async fn over any future, testable by polling it once on `core::future::ready` with a no-op waker). One policy is not pure: `managesieve_session_open` in the `run_traits!` block of src/client.rs (lines 201 to 226) closes the stream when `managesieve_session_start` fails; its target is an extracted coroutine, sketch `async fn managesieve_session_open_closing<V: ManagesieveRunIo>(io: Io<V>, transport: &ManagesieveSessionTransport, sasl: Option<Sasl>, opts: ManagesieveSessionOpenOptions) -> Result<(ManagesieveSession, ManagesieveSessionOpenData), ManagesieveClientError>`, the trait method calling it, unit tested by hand (question 2).

| Test | Cat | Via | Reason | Target |
| --- | --- | --- | --- | --- |
| a_failed_write_loses_the_session | P | fake: tests/scripted/net.rs `NetScripted` in `blocking::App` | Session marked lost on a send failure, next refused. | `guard` unit tests; row `Send(Net)` exists; by hand: putscript write failed (new H scenario in src/rfc5804/putscript.rs) |
| a_timed_out_response_answers_no_later_command | P | fake: tests/scripted/net.rs `NetScripted` in `blocking::App` | Same, on a read timeout. | `guard`; row `Send(Net(TimedOut))` exists; covered by hand: send::a_failed_read_returns_the_host_error |
| a_malformed_line_fails_no_later_command | P | fake: tests/scripted/net.rs `NetScripted` in `blocking::App` | Same, on a parse failure. | `guard`; row `ParseResponse` exists; by hand: send::a_malformed_response_returns_a_parse_error |
| an_unread_cancellation_reply_fails_every_later_command | P | fake: tests/scripted/net.rs `NetScripted` in `blocking::App` | Same, on a failed cancellation. | `guard`; row `CancelFailed` exists; by hand: authenticate::an_unanswered_cancellation_returns_the_mechanism_error |
| a_refusal_read_whole_keeps_the_connection | P | fake: tests/scripted/net.rs `NetScripted` in `blocking::App` | A NO keeps the session. | `guard`; row `Rejected(No)` exists; by hand: noop::rejected_returns_rejected_error |
| a_bye_fails_every_later_command | P | fake: tests/scripted/net.rs `NetScripted` in `blocking::App` | A BYE loses the session. | `guard`; row `Rejected(Bye)` exists; by hand: send::a_bye_read_before_the_command_ends_it |
| a_bye_loses_the_connection_whichever_command_it_answers | P | fake: tests/scripted/net.rs `NetScripted` in `blocking::App` | BYE loses it for every command, greeting and AUTHENTICATE's capabilities included. | `is_connection_lost` rows per error type (BYE through `rejection()`); each command's BYE is its coroutine's completion |
| a_bye_loses_the_connection_at_every_step_of_the_opening | P | fake: tests/scripted/net.rs `NetScripted` in `blocking::App` | BYE at greeting, STARTTLS, AUTHENTICATE, and the stream closed. | `managesieve_session_open_closing` by hand (BYE then `Close`) plus `is_connection_lost` rows |
| a_refused_opening_closes_its_stream | P | fake: tests/scripted/net.rs `NetScripted` in `blocking::App` | Cleartext refusal closes the stream. | `managesieve_session_open_closing` by hand: greeting then `Close` |
| a_scram_opening_draws_its_nonce_from_the_random_module | D | fake: tests/scripted/net.rs `NetScripted` and tests/scripted/random.rs `RandomScripted` in `blocking::App` | The nonce is drawn by the coroutine: mechanisms.rs authenticate::an_empty_scram_nonce_is_drawn_from_the_host; routing `RandomBytes` to a module is io-free's `app!` (`scram`). | Delete |
| authenticate_draws_an_empty_scram_nonce_from_the_random_module | D | fake: tests/scripted/net.rs `NetScripted` and tests/scripted/random.rs `RandomScripted` in `blocking::App` | Same covering test (`scram`). | Delete |
| a_random_module_failing_writes_no_authenticate | F | fake: tests/scripted/net.rs `NetScripted` and tests/scripted/random.rs `RandomScripted` in `blocking::App` | `Random` answered with an error through the fake random module (`scram`); no H test answers `Random` with an error, `Scripted::pump` always answers 0, 1, 2. | Rewrite by hand: `managesieve_authenticate`, SCRAM-SHA-256 empty nonce, `Random` answered `Err(RandomError::Unavailable)`, no write, `ManagesieveAuthenticateError::Random`, Display "client nonce not drawn" (question 5); the close half goes to `managesieve_session_open_closing` |
| a_refused_authentication_keeps_the_connection | P | fake: tests/scripted/net.rs `NetScripted` in `blocking::App` | NO to AUTHENTICATE keeps the session. | `guard`; add row `ManagesieveAuthenticateError::Rejected(No)` (kept); by hand: authenticate::rejected_returns_rejected_error |
| a_wrong_server_signature_fails_every_later_command | P | fake: tests/scripted/net.rs `NetScripted` and tests/scripted/random.rs `RandomScripted` in `blocking::App` | Signature failure loses the session (`scram`). | `guard`; add the server-signature row (lost); by hand: authenticate::a_wrong_server_signature_says_the_server_accepted |
| a_final_answer_not_decoded_loses_the_connection | P | fake: tests/scripted/net.rs `NetScripted` in `blocking::App` | Undecodable final answer loses it. | `guard`; row `InvalidChallenge` exists; by hand: authenticate::a_final_answer_not_decoded_says_the_server_accepted |
| a_run_dropped_mid_command_loses_the_session | D | fake: tests/scripted/net.rs `NetScripted` in `blocking::App` | The out-of-step mark is io-free's and io-net's (their tests/run.rs `a_run_dropped_mid_command_refuses_the_next`); this crate's part is the `NetOutOfStep` row of `is_connection_lost`. | Delete (question 3) |
| the_connection_is_lost_out_of_step_or_closed_only | U | - | Already pure, builds errors only. | src/client/error.rs, `ManagesieveClientError::is_connection_lost` |
| a_failed_command_names_itself_and_says_each_level_once | U | fake: tests/scripted/net.rs `NetScripted` in `blocking::App` | Display and `source` chain of each command's error; the fake catalogue only produces the values. | src/client/error.rs, `Display`/`Error::source` over constructed errors; each coroutine's command name already asserted by its H rejected test |
| starttls_upgrades_then_reads_the_capabilities_again | D | fake: tests/scripted/net.rs `NetScripted` in `blocking::App` | Covered by session.rs starttls_reaches_the_upgrade_then_reads_the_new_capabilities; the by-hand path through `guard` is the `no_run` doctest of src/client.rs. | Delete; the real upgrade is gap 2 |
| the_async_commands_run_and_are_send | F | fake: tests/scripted/net.rs `NetScripted` in `futures::App` (`app_async!`) | `app_async!` over the fakes, polled with a no-op waker; the Send bound is checked at compile time by `send`. | Integration on Stalwart: an `app_async!` catalogue over io-net-std and io-random-std opens a session and lists scripts, each future passed through a `fn send<T: Send>` (gap 1) |

## Test-only code in production files

| File | Lines | Count | What | Removing it needs |
| --- | --- | --- | --- | --- |
| src/utils.rs | 22, 28, 271, 302, 314, 320, 337 | 7 | `#[cfg(any(feature = "client", test))]` on the `format`/`String` import, `QUOTED_MAX`, `quote`, `literal`, `string`, `escape_byte_string` and `is_quoted_special`: the `test` arm compiles these client-only items in a build without `client` so that two lexer tests run there | `#[cfg(feature = "client")]` on the seven, and on `quotes_what_fits_and_falls_back_to_a_literal`, `escapes_bytes_for_a_trace_log` and the `QUOTED_MAX` import of the test module; the `--no-default-features` CI step then runs 9 lexer tests instead of 11, the two still running under `client` |

Checked and clean: no `#[cfg(test)]` item outside the `tests` module of src/utils.rs, no `#[doc(hidden)]`, no test-only constructor, variant, constant or trait default. `ManagesieveSession` has `pub` fields (`handle`, `lost`) tests build directly (`fresh`), but an application holds and inspects them; `default_port` and `default_alpn` have no in-crate caller but Himalaya calls `default_port` (src/sieve/client.rs).

## Fakes in tests/

| File | Lines | Count | Used by | Replaced by |
| --- | --- | --- | --- | --- |
| tests/scripted/net.rs | 1 to 60 | 60 | client.rs 19 tests, exchange.rs 7, logs.rs 1 | P: `guard` and `is_connection_lost` unit tests and `managesieve_session_open_closing` by hand; F: hand rewrites and Stalwart integration; G: logs.rs by hand; D: deleted |
| tests/scripted/random.rs | 1 to 59 | 59 | same catalogues; asserted by client.rs a_scram_opening_draws_its_nonce_from_the_random_module, authenticate_draws_an_empty_scram_nonce_from_the_random_module, a_random_module_failing_writes_no_authenticate, a_wrong_server_signature_fails_every_later_command | the H nonce test and the hand rewrite of the random failure |
| tests/scripted/mod.rs | 14, 15 | 2 | `pub mod net; pub mod random;` | deleted with the two files; `Script::extend`, `Step::Close` and the `Close` arm of `describe` become dead and go too |
| tests/client.rs | 53 to 65, 876 to 935 | 73 | the catalogues `blocking`, `futures` and their glue (`open`, `fresh`, `localhost`, `tcp`, `plain`, `inline`, `block_on`) | deleted with the binary once its rows moved |
| tests/exchange.rs | 42 to 47, 377 to 407 | 37 | the catalogue `blocking` and `serve` | deleted with the binary |
| tests/logs.rs | 230 to 233 | 4 | the `app!` catalogue | the hand drive of the G rewrite |

## Integration gaps

All on Stalwart in a local container, as io-imap and io-smtp run it: a tests/stalwart.sh booting `stalwartlabs/stalwart` with the ManageSieve listener (4190) mapped to the host and an account provisioned, a tests/stalwart.rs whose tests are `#[ignore]`d and run against an `app!`/`app_async!` catalogue over io-net-std and io-random-std, and a `stalwart-tests` job in .github/workflows/tests.yml running `./tests/stalwart.sh` then `nix develop -c cargo test --test stalwart -- --ignored`. Never Posteo.

1. Whole script lifecycle over one connection, blocking and async: open, AUTHENTICATE PLAIN, HAVESPACE, PUTSCRIPT (with and without WARNINGS), LISTSCRIPTS, GETSCRIPT, SETACTIVE on and off, RENAMESCRIPT, DELETESCRIPT, NOOP tagged, LOGOUT; the async catalogue's futures asserted `Send`. Replaces exchange.rs lifecycle and client.rs the_async_commands_run_and_are_send.
2. TLS: STARTTLS on 4190 then capabilities re-read, and implicit TLS on `sieves://`. Needs io-net-std to trust the container's certificate (question 6); io-imap's script instead maps its TLS listener as plain.
3. Real rejections and codes: DELETESCRIPT of the active script (NO (ACTIVE)), GETSCRIPT and SETACTIVE of an unknown name (NONEXISTENT), PUTSCRIPT and CHECKSCRIPT of an invalid script (NO with text or literal), RENAMESCRIPT onto a taken name (ALREADYEXISTS), AUTHENTICATE with a wrong password (NO kept, next command runs); QUOTA codes if Stalwart's quota can be set low.
4. SASL interop against a peer that did not learn the exchange from us: SCRAM-SHA-256 (server-final in the SASL code or as a challenge), CRAM-MD5, LOGIN, OAUTHBEARER if the container issues tokens; each only if Stalwart offers it on ManageSieve (question 4), else Dovecot (question 4).
5. Capability parsing over a real server's values (SIEVE extensions, SASL list, VERSION, MAXREDIRECTS, OWNER after AUTHENTICATE).

Left uncovered by any real implementation after the change: a server without `VERSION` (Cyrus timesieved, local-server-testing), a BYE sent by a real server mid-session (no container triggers one on demand; the policy is unit tested), a run dropped mid-command (Q3).

## Answered by the rulings

- First version Q1 (no ManageSieve account, live tier): rulings 2 and 8, Stalwart in a local container is integration; listed as gaps to fill.
- First version Q2 (one shared hand driver for the moved tests): it is a hand driver, not a fake (the correction); its place in a library is the family's Q6, below.
- First version Q3 (drip.rs global allocator in the unit binary): ruling 9, stays in tests/ alone in its binary, driven by hand.
- First version Q4 (logs.rs global logger in the unit binary): ruling 9, same; it must drive by hand rather than through the fake.
- First version Q6 (compile-only Send assertion): ruling 2, becomes the async half of the Stalwart lifecycle (gap 1).

## Questions for the owner

1. Q6 of the family (io-free cairn/changes/family-two-level-tests): the 104 H tests and the tests/scripted/mod.rs hand driver (257 lines, less the fake glue) move down to src/ or stay in tests/. Not decided here. The G binaries need a driver either way: drip.rs has its own; logs.rs would keep `mod scripted` (hand-driver part) or copy a loop.
2. P: test `ManagesieveSession::guard` as it stands (polled once on ready futures with a no-op waker) or split it into sync `admit`/`settle` halves? And may the opening's close-on-failure be extracted from the `run_traits!` body (src/client.rs lines 201 to 226) into `managesieve_session_open_closing`, a production refactor with no behaviour change? Ruling 3 asks for a pure decision; here the decision is "close on any failed start", so the unit is the extracted coroutine. Without it that policy has no unit test.
3. `a_run_dropped_mid_command_loses_the_session` is D on io-free's and io-net's tests/run.rs, themselves under the same rulings: if those go, the out-of-step path is covered here only by the `NetOutOfStep` row of `is_connection_lost`.
4. local-server-testing (active since 2026-08-25): fold its Stalwart half into this change's gaps and keep the Dovecot devshell and the Cyrus run as its own change (Dovecot is a real server but not in ruling 2's container list), or abandon it? Whether Stalwart offers SCRAM-SHA-* and CRAM-MD5 on ManageSieve is unchecked; if not, gap 4 needs Dovecot or stays open. Whether Fastmail exposes ManageSieve to the test account is unchecked too; ruling 8 names Stalwart for ManageSieve, so no account test is proposed.
5. The hand rewrite of a_random_module_failing_writes_no_authenticate needs a `Random` answered with an error: add a step to the shared hand driver (`Scripted::pump` answers every `Random` with 0, 1, 2, tests/scripted/mod.rs lines 224 to 230), or a local loop in that test?
6. TLS on Stalwart (gap 2): provision a certificate io-net-std trusts (a test CA through the script), or run the lifecycle over cleartext with `allow_cleartext_auth` as io-imap does and leave STARTTLS and `sieves://` uncovered?
