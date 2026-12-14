---
cairn: delta
change: two-level-tests
---

# Delta: testing

Folded into cairn/spec/testing.md on 2026-12-14 for the rows that landed; the requirement "Whole exchanges" keeps tests/client.rs and tests/exchange.rs until the owner rows are ruled.

## ADDED Requirements

### Requirement: Two levels
Tests SHALL live on two levels (GUIDELINES tests-002). Unit tests SHALL live in the `tests` module closing a file of src/ and touch no network: the lexer of src/utils.rs, the response parser of src/rfc5804/response.rs, the capability parser of src/rfc5804/capability.rs, the URL table and default port of src/session.rs, the `Debug` of the AUTHENTICATE command, and the connection-lost rule and error chains of src/client/error.rs over constructed errors. Tests of the public API driving a coroutine by hand SHALL live in tests/, sharing the one hand driver of tests/scripted/mod.rs. Integration tests SHALL run the public API against a real server in a local container; none exists yet. Production code SHALL hold no test code: no `#[cfg(test)]` item outside the test modules, no test-only constructor, variant or constant. No item SHALL be made public for a test.

### Requirement: Logs
tests/logs.rs SHALL install a capturing logger and drive AUTHENTICATE, PUTSCRIPT and CHECKSCRIPT by hand on the shared hand driver, alone in its binary, asserting that neither the script, the password nor the payload carrying it is logged.

### Requirement: The hand driver
The hand driver of tests/scripted/mod.rs SHALL take the shape io-imap's and io-smtp's take: the steps `Write`, `Read`, `ReadForever`, `Connect`, `ConnectWith`, `TlsUpgrade`, `Close` and `Fail`; `script` returning the output of a coroutine, `run` returning it with the bytes left unread, and `Scripted`, running coroutines one after the other over one read buffer, resuming a `Pump` in the test's thread and answering each request in process, with no socket and no catalogue. `Scripted` SHALL hand the bytes 0, 1, 2 and so on to a coroutine asking `RandomBytes`. A canned read larger than the free space of the buffer SHALL be handed over in as many reads as it takes. While tests/client.rs and tests/exchange.rs stay, the same steps SHALL drive tests/scripted/net.rs, the net module of their test catalogues, a request with no step left panicking as a host giving up mid-command, and tests/scripted/random.rs SHALL be their random module, handing known bytes or failing.

## MODIFIED Requirements

### Requirement: Unit tests per coroutine
Each command coroutine SHALL be driven by hand on the hand driver of tests/scripted/mod.rs, in tests/commands.rs (one module per command, the command exchange of `send` too), tests/mechanisms.rs (AUTHENTICATE, the RFC 7677 SCRAM-SHA-256 exchange whole and a success refused before the server was verified) and tests/session.rs (the session opening): a success, a rejection, an EOF, and whatever that command gets wrong on its own. They SHALL pin the exact bytes the command puts on the wire.

### Requirement: Wire-level tests
The lexer and the response parser SHALL carry their own unit tests, every command resting on them and the cases that matter there never showing up in a command test: a literal resuming a logical line, a response code holding one, a name that cannot be quoted, a malformed marker, a hostile size. The response parser's tests SHALL compile with no feature.

### Requirement: Whole exchanges
tests/client.rs SHALL run the extension traits on test catalogues over the scripted net and random modules of tests/scripted/net.rs and tests/scripted/random.rs, blocking and asynchronous: which failures lose the session, the opening's closed stream, a random module failing, a run dropped mid-command. tests/exchange.rs SHALL run one whole script lifecycle on a test catalogue, asserting the exact bytes each command sends. Both SHALL go once the owner rules on the session guard's unit tests, the opening's close-on-failure, the out-of-step coverage and a failing random draw in the hand driver, and once a Stalwart container suite replaces the lifecycle (change two-level-tests). tests/mechanisms.rs SHALL sweep every mechanism the build enables and assert each goes out under the name it is registered with, a dozen near-identical arms being where two of them land on the same place.

### Requirement: Reading cost
tests/drip.rs SHALL feed the readers a response a byte at a time under a counting allocator and assert that the bytes they allocate follow the size of the response rather than the number of reads, alone in its binary, driven by hand. The assertion SHALL NOT rest on a clock.

### Requirement: Feature matrix
The test suite SHALL pass with no default features, with `client` alone, with `client` and `url`, with the default set, and with all features, each compiling a different set of mechanisms and layers. A test file driving the coroutines or the extension traits SHALL gate on `client`, and a unit test of a client-only item SHALL gate on `client` too.

## REMOVED Requirements

### Requirement: Test layout
Replaced by "Two levels": src/ no longer holds only the unit tests of private items.

### Requirement: The scripted host
Replaced by "The hand driver": the scripted net and random modules are fakes under tests-002 and stay only while tests/client.rs and tests/exchange.rs do.
