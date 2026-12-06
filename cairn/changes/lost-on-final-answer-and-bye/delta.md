---
cairn: delta
change: lost-on-final-answer-and-bye
---

## ADDED Requirements

## MODIFIED Requirements

### Requirement: End of exchange
The final server data MAY arrive in the `SASL` response code of the OK; it SHALL be decoded and fed to the mechanism before the exchange is closed. The mechanism SHALL then be resumed with `SaslArg::Done`, so one performing mutual authentication refuses an exchange that ended before it verified anything.

A failure of any of the three (data that is not base64, a mechanism refusing the data, a mechanism refusing the end) SHALL fail the exchange with `Unverified`, holding that failure: the server answered OK and holds a session the client did not verify, which no cancellation undoes. `Unverified` SHALL print the message of the failure it holds, then `after the server accepted the exchange`, and SHALL return that failure's source.

#### Scenario: A wrong server signature
- GIVEN a SCRAM exchange whose OK carries a server signature that does not verify
- WHEN the exchange ends
- THEN it fails with `Unverified` holding the mechanism's `ServerSignatureMismatch`, and nothing is written after the client's final message

### Requirement: Connection lost
`ManagesieveClientError::is_connection_lost` SHALL be true for every error after which no command may run on the stream. Those leaving it out of step with the server: a network failure or a read deadline passed, the end of the stream, a line that does not lex or parse, `ResponseTooLarge`, an AUTHENTICATE cancellation not written or whose reply was not read whole (`CancelFailed`), a challenge left unanswered (`InvalidChallenge`), a greeting or a STARTTLS OK carrying more bytes, a failed connect or TLS upgrade, a failure of the implementor's transport, and `ConnectionLost`. And those ending the session: a BYE completion, whichever command or step of the session opening it answered, and an AUTHENTICATE the server accepted while the client refused its final answer (`Unverified`). It SHALL be false for a NO read whole, for a refusal before any write, for an OK ending AUTHENTICATE early (`UnexpectedOk`) and for a mechanism's failure on a challenge, cancelled properly.

Every variant of `ManagesieveAuthenticateError` SHALL be classed by name, with no wildcard over them. The raw passthrough returns a BYE in its response, not in an error: its caller reads the status.

`ManagesieveClientStd` SHALL refuse every command after such an error with `ManagesieveClientError::ConnectionLost`, without writing it, until a new client connects. The client traits SHALL document that an application implementing `run` on its own host does the same, with `is_connection_lost`.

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
