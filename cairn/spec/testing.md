---
cairn: spec
capability: testing
status: current
---

# Testing

### Requirement: Unit tests per coroutine
Each command coroutine SHALL be tested on the scripted host of tests/scripted/mod.rs, in tests/commands.rs (one module per command, the command exchange of `send` too), tests/mechanisms.rs (AUTHENTICATE) and tests/session.rs (the session opening): a success, a rejection, an EOF, and whatever that command gets wrong on its own. They SHALL pin the exact bytes the command puts on the wire.

### Requirement: Test layout
src/ SHALL hold only the unit tests of private items (the lexer of src/utils.rs); every test going through the public API SHALL live in tests/, grouped into a few topical files, each one binary. No item SHALL be made public for a test.

### Requirement: Wire-level tests
The lexer and the response parser (tests/response.rs) SHALL carry their own tests, every command resting on them and the cases that matter there never showing up in a command test: a literal resuming a logical line, a response code holding one, a name that cannot be quoted, a malformed marker, a hostile size.

### Requirement: Whole exchanges
tests/client.rs SHALL run the extension traits on test catalogues over the scripted net and random modules, blocking and asynchronous: the session opening and its closed stream, the SCRAM nonce, which failures lose the session, a run dropped mid-command, the error chain of a failed command, STARTTLS by hand. tests/exchange.rs SHALL run whole sessions on a test catalogue, asserting the exact bytes each command sends, so the framing, the serialisers, the parser, the session and the catalogue have to agree. tests/mechanisms.rs SHALL sweep every mechanism the build enables and assert each goes out under the name it is registered with, a dozen near-identical arms being where two of them land on the same place. No test SHALL reach a real server.

### Requirement: Reading cost
tests/drip.rs SHALL feed the readers a response a byte at a time under a counting allocator and assert that the bytes they allocate follow the size of the response rather than the number of reads. The assertion SHALL NOT rest on a clock.

### Requirement: Feature matrix
The test suite SHALL pass with no default features, with `client` alone, with `client` and `url`, with the default set, and with all features, each compiling a different set of mechanisms and layers. A test file driving the coroutines or the extension traits SHALL gate on `client`.

### Requirement: Coverage
Every line of the library SHOULD be reachable from a test, measured with cargo-tarpaulin over all features. Production code SHALL NOT be shaped to move the number: code no meaningful test can reach is deleted rather than covered, and code a tool misreads is documented rather than rewritten. The examples and the fuzz package SHALL be excluded from the measured surface, which tarpaulin.toml does.

### Requirement: Fuzz targets
The repository SHALL carry a cargo-fuzz package, unpublished and detached from the library's cargo workspace, the framing being hand-written index arithmetic over bytes chosen by a network peer. The nightly toolchain and cargo-fuzz it needs SHALL be exposed as the `fuzz` devShell of the repository flake.

A `parse` target SHALL assert that arbitrary input always yields a response, an incomplete signal or a typed error, never a panic and never a non-terminating loop, and that a response holds together: the bytes consumed within the buffer, no string longer than them, the same response from the same bytes.

A `read` target SHALL deliver the same bytes in arbitrary splits, followed by EOF, through a pump to `managesieve_response_read` and to the authentication exchange. It SHALL assert split invariance, `managesieve_response_read` standing after each read where `ManagesieveResponse::parse` stands on the bytes fed so far, down to the bytes left unread, and a cost bound, the bytes a resume of a reader allocates staying within a constant per byte fed whatever the number of reads. Neither reader SHALL ask for a read after EOF.

### Requirement: The scripted host
The scripted host of tests/scripted/mod.rs SHALL take the shape io-imap's and io-smtp's take: the steps `Write`, `Read`, `ReadForever`, `Connect`, `ConnectWith`, `TlsUpgrade`, `Close` and `Fail`; `script` returning the output of a coroutine, `run` returning it with the bytes left unread, and `Scripted`, running coroutines one after the other over one read buffer. The same steps SHALL drive tests/scripted/net.rs, the net module of the test catalogues, a request with no step left panicking as a host giving up mid-command; tests/scripted/random.rs SHALL be their random module, handing known bytes or failing, and `Scripted` SHALL hand the same bytes (0, 1, 2 and so on) to a coroutine asking `RandomBytes`. A canned read larger than the free space of the buffer SHALL be handed over in as many reads as it takes.
