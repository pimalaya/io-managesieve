# Contributing guide

Thank you for investing your time in contributing to I/O ManageSieve.

Whether you are a human or an AI agent, read these in order before touching the code:

1. the [Pimalaya README](https://github.com/pimalaya) for what the project is and how its repositories stack;
2. the [Pimalaya CONTRIBUTING](https://github.com/pimalaya/.github/blob/master/CONTRIBUTING.md) guide, which chains to the shared architecture and guidelines;
3. the inline header documentation, starting with src/lib.rs: it is the architecture document of this crate;
4. the cairn/ folder for the development history and living plans (the Cairn convention: spec/, changes/, log/).

Everything below documents only what differs from the Pimalaya standards.

## One coroutine for every authentication mechanism

io-imap and io-smtp carry one module per SASL mechanism. This crate carries one, `rfc5804::authenticate`, and dispatches on `io_sasl::mechanism::Sasl` inside it. The reason is the protocol rather than a preference: those two frame each mechanism differently, IMAP through the `AuthMechanism` grammar of imap-types and SMTP through the AUTH command plus a per-mechanism capability refresh, while RFC 5804 frames them all identically, a mechanism name and a base64 string each way. A module per mechanism would be the same file twelve times.

Adding a mechanism to io-sasl therefore adds one arm to the private `Mechanism` enum, one arm to its `resume`, and one variant to `ManagesieveAuthenticateError`. A mechanism whose exchange is not the standard challenge-response, which today means the two Kerberos relays, is refused by name instead: framing one takes a yield vocabulary this coroutine does not have, and pretending otherwise would send the caller's own token where the server's challenge belongs.

## Deviation from io-imap and io-smtp

The response parser is one pass rather than `is_complete` then `parse`. Finding where a response ends means walking its literals, which is the same walk as reading its tokens, so `ManagesieveResponse::parse` answers `None` while the response is incomplete and returns the response plus the bytes it consumed once it is. The coroutines do not call it: they keep that walk where the last read left it and take one logical line at a time, so a byte is searched, lexed and copied once however a peer splits its response over the reads.

## Feature matrix

`client` gates the coroutines on io-free and the io-net and io-random requests, the blessed exceptions, and the extension traits `ManagesieveRun` and `ManagesieveRunAsync`, all no_std. No feature builds a host nor picks a TLS provider: the application's catalogue does, its net module owning the TLS settings, the proxy and the deadlines. `url` adds the session's URL reading.

`scram` pulls the crypto crates the SCRAM exchange needs and no randomness: the coroutines take the nonce with the credentials, and `managesieve_session_open` draws a missing one from the catalogue's random module, so the crate needs neither `rand` nor std. It enables both io-sasl SCRAM features rather than one: RFC 5804 section 2.1 tells client implementations to implement SCRAM-SHA-1, so a default build carrying only the SHA-2 profiles would not conform.

`cram-md5` adds the legacy digest mechanism and stays off, so a build gets a weak mechanism only by asking for it. It is worth having at all because ManageSieve is the one protocol in this family whose framing carries a server-first mechanism without a special case.

Build the shapes that differ:

```sh
cargo build --no-default-features             # the response vocabulary alone, no_std
cargo build --no-default-features -F client   # the coroutines, no_std
cargo build                                   # the coroutines and SCRAM
cargo build --all-features                    # the legacy mechanism too
```

## Tests

Two levels (GUIDELINES tests-002). Unit tests live in the `tests` module closing a file of src/ and touch no network: the lexer (src/utils.rs), the response parser (src/rfc5804/response.rs), the capability parser, the URL table, and the connection-lost rule and error chains of src/client/error.rs over constructed errors. The lexer and the response parser carry their own, since every command rests on them and the cases that matter there (a literal resuming a line, a response code holding one, a name that cannot be quoted) never show up in a command test. tests/commands.rs, tests/session.rs and tests/mechanisms.rs drive each coroutine of the public API by hand on the one hand driver of tests/scripted/mod.rs, which resumes a `Pump` in the test, checks each write byte for byte and answers each read with canned bytes, and pin what it puts on the wire and what it makes of the reply, in the shape io-imap's auth coroutines set: a success, a rejection, an EOF, plus whatever that command gets wrong on its own; tests/mechanisms.rs also replays the SCRAM-SHA-256 exchange published in RFC 7677 section 3, checks that a server answering OK without a server-final is refused, and sweeps every mechanism the build enables, asserting each goes out under the name it is registered with, which is the one mistake a dozen near-identical dispatch arms actually make. tests/drip.rs and tests/logs.rs install a process-global instrument (a counting allocator, a capturing logger), so each sits alone in its binary and drives by hand: drip.rs feeds the readers a response a byte at a time and asserts that what they allocate follows the size of the response rather than the number of reads, which is how a reader starting over at each read shows without a clock; logs.rs asserts no script or password is logged. tests/client.rs and tests/exchange.rs still run the commands of `ManagesieveRun` and `ManagesieveRunAsync` on test catalogues over the scripted net and random modules of tests/scripted/, pinning which failures lose the session, the stream closed on a failed opening and a whole lifecycle; they go once the owner rules on their replacements and a Stalwart container suite exists (cairn/changes/two-level-tests).

The example opening each module is one more layer, thin but load-bearing: it is the pump loop a consumer copies, and it runs as a doctest.

```sh
cargo test --no-default-features
cargo test
cargo test --all-features
```

## Coverage

The crate is small enough to keep almost fully covered, and it stays that way:

```sh
cargo tarpaulin --all-features --skip-clean --out Stdout
```

Never twist the code to move the number. Code no test can reach is either dead, and goes, or is worth a test that means something on its own.

The number to expect is 94.26% (837 of 888 lines, `--engine llvm`, all features, 2026-12-05, after the move to io-free removed the `State` enums whose `Display` impls the old 89.37% counted short). The std client it counted short (its TLS arms and host failures) left the crate on 2026-12-09, so the figure is to measure again. A drop below that figure should be treated as untested code until a mutation shows otherwise.

tarpaulin.toml keeps the examples and the fuzz targets out of the measured surface: the first need a live server, reached through the io-net-std, io-env-std and io-random-std modules, the second are a separate cargo package the coverage run never builds.

## Fuzzing

Two coverage-guided targets under [fuzz/](./fuzz), described in [fuzz/README.md](./fuzz/README.md): `parse` hands `ManagesieveResponse::parse` arbitrary bytes, and `read` hands the two readers the same bytes in arbitrary splits, holding them to what the parser says of the whole and to an allocation bound that follows the bytes fed rather than the number of reads. A change to the lexer, to the literal handling or to either reader is worth a run of both.

They need the nightly toolchain cargo-fuzz builds against, which the `fuzz` devShell of the flake carries, unlike the default one:

```sh
nix develop .#fuzz --command cargo fuzz run parse
nix develop .#fuzz --command cargo fuzz run read
```

## What belongs elsewhere

Sieve itself. This library never parses a script: the server compiles it and reports where it went wrong, which is the whole point of `CHECKSCRIPT`. A caller wanting to validate locally reaches for a Sieve implementation, not for this crate.

Authentication payloads. io-sasl computes what a mechanism sends and checks what it receives; this crate carries the bytes, base64-encodes them and frames them. A mismatched server signature is io-sasl's failure, a challenge arriving where the grammar has none is this crate's.

Sockets, TLS, proxies and deadlines. The application's catalogue holds them, in its net module ([io-net-std](https://github.com/pimalaya/io-net-std) is one). The coroutines name a transport and never touch one.
