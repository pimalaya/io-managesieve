---
cairn: delta
change: one-command-error
---

## ADDED Requirements

### Requirement: Client error
`ManagesieveClientError` SHALL hold the failure of every command with no failure of its own in one variant, `Command(ManagesieveCommandError)`, and one variant for each coroutine error of its own shape (`Greeting`, `StartTls`, `Authenticate`, `ScriptGet`, `Raw`, `SessionOpen`), each with a `From`, so `run` takes any coroutine of the crate. A variant holding a coroutine error SHALL print that error's message and return its source: the client error adds no level to the chain.

#### Scenario: A command refused through the client
- GIVEN each command with no failure of its own, GETSCRIPT and the CAPABILITY following an AUTHENTICATE, answered ``NO (ACTIVE) "in use"`` through a client
- WHEN its error chain is walked through `source()`
- THEN it reads `ManageSieve <COMMAND> failed: NO (ACTIVE) in use` alone, naming the command sent, and the connection is kept

## MODIFIED Requirements

### Requirement: Error shape
A command with no failure of its own (CAPABILITY, LOGOUT, NOOP, UNAUTHENTICATE, HAVESPACE, LISTSCRIPTS, PUTSCRIPT, CHECKSCRIPT, SETACTIVE, DELETESCRIPT, RENAMESCRIPT) SHALL fail with `send::ManagesieveCommandError`, written by hand with its own `Display` and `Error`: a struct holding `command`, the name of the command as its message prints it, and `failure`, a `ManagesieveCommandFailure`, either `Rejected(ManagesieveCompletion)` for a NO or BYE, or `Send`, wrapping the base exchange, whose `Net` variant carries the host's failure of a network request. It SHALL read `"ManageSieve <COMMAND> failed"`, a rejection printing its completion after the message. Those commands and GETSCRIPT SHALL run on one crate-private step, `send::managesieve_send_ok`, which sends, names the command and turns a NO or BYE into the rejection: no other code SHALL build the common error for them.

A command with a failure of its own SHALL declare its own error enum, written by hand the same way. It SHALL hold the common error in one `Command` variant when it runs on that step (GETSCRIPT, beside `MissingScript`), and SHALL keep its own `Rejected` and `Send` variants when it reads the stream itself or checks it between the send and the status (the greeting, STARTTLS, AUTHENTICATE; the raw passthrough has `Send` alone). `ManagesieveAuthenticateError::Capability` SHALL hold the common error of the CAPABILITY following the exchange.

A message SHALL say its own level only: a wrapped error SHALL be returned by `source()` and never printed by the error wrapping it, and a variant standing for a whole error of another coroutine SHALL print that error's message and return its source. RFC wire tokens SHALL keep their exact spelling.

#### Scenario: A read timing out
- GIVEN a NOOP whose read fails with the host's `TimedOut`
- WHEN its error chain is walked through `source()`
- THEN it reads `ManageSieve NOOP failed`, `ManageSieve command failed`, `Network request timed out`

### Requirement: Connection lost
`ManagesieveClientError::is_connection_lost` SHALL be true for every error after which no command may run on the stream. Those leaving it out of step with the server: a network failure or a read deadline passed, the end of the stream, a line that does not lex or parse, `ResponseTooLarge`, an AUTHENTICATE cancellation not written or whose reply was not read whole (`CancelFailed`), a challenge left unanswered (`InvalidChallenge`), a greeting or a STARTTLS OK carrying more bytes, a failed connect or TLS upgrade, a failure of the implementor's transport, and `ConnectionLost`. And those ending the session: a BYE completion, whichever command or step of the session opening it answered, and an AUTHENTICATE the server accepted while the client refused its final answer (`Unverified`). It SHALL be false for a NO read whole, for a refusal before any write, for an OK ending AUTHENTICATE early (`UnexpectedOk`) and for a mechanism's failure on a challenge, cancelled properly.

Every variant of `ManagesieveClientError`, and of each coroutine error it holds, SHALL be classed by name, with no wildcard over them. The raw passthrough returns a BYE in its response, not in an error: its caller reads the status.

`ManagesieveClientStd` SHALL refuse every command after such an error with `ManagesieveClientError::ConnectionLost`, without writing it, until a new client connects. The client traits SHALL document that an application implementing `run` on its own host does the same, with `is_connection_lost`. `ManagesieveClientAsync` SHALL document as well that a `run` future dropped before it completes leaves the response of its command on the stream: its implementation opens a new stream, or refuses the next command as io-free's `RunGuard` does.

#### Scenario: A response late past the read deadline
- GIVEN a command failing at its read deadline, its response arriving after
- WHEN the next command is asked of the std client
- THEN it fails with `ConnectionLost`, nothing is written, and the late response answers nothing

#### Scenario: A session closed by the server
- GIVEN a command answered with a BYE
- WHEN the next command is asked of the std client
- THEN it fails with `ConnectionLost` and nothing is written

#### Scenario: A server signature that does not verify
- GIVEN a SCRAM exchange failing with `Unverified` on its OK
- WHEN the next command is asked of the std client
- THEN it fails with `ConnectionLost` and nothing is written

## REMOVED Requirements
