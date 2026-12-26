---
cairn: delta
change: pre-merge-review
---

## ADDED Requirements

### Requirement: Command trace
`send::managesieve_send` SHALL trace the first line of a command only, and the count of the bytes after it: a literal following that line carries a script, which no log SHALL hold at any level. The authentication exchange SHALL trace none of the bytes it writes.

#### Scenario: A script stored
- GIVEN a logger capturing every level
- WHEN `script_put` and `script_check` send a script, after a PLAIN authentication
- THEN the PUTSCRIPT line is traced, and no line holds the script, the password or the payload carrying it

## MODIFIED Requirements

### Requirement: Error shape
Each command SHALL declare its own error enum, written by hand with its own `Display` and `Error`, reading `"ManageSieve <COMMAND> failed"`, with a `Rejected(ManagesieveCompletion)` variant for a NO or BYE, printing the completion after the message, and a `Send` variant wrapping the base exchange, whose `Net` variant carries the host's failure of a network request. A message SHALL say its own level only: a wrapped error SHALL be returned by `source()` and never printed by the error wrapping it, and a variant standing for a whole error of another coroutine SHALL print that error's message and return its source. RFC wire tokens SHALL keep their exact spelling.

#### Scenario: A read timing out
- GIVEN a NOOP whose read fails with the host's `TimedOut`
- WHEN its error chain is walked through `source()`
- THEN it reads `ManageSieve NOOP failed`, `ManageSieve command failed`, `Network request timed out`

### Requirement: Dependencies
The vocabulary SHALL depend on no crate, and the coroutine layer only on `base64`, `io-free`, `io-sasl`, `log` and `secrecy`; no error SHALL be derived by a crate. `base64`, `io-free`, `io-sasl`, `log`, `pimalaya-stream`, `rand`, `secrecy` and `url` SHALL be optional and pulled by the features needing them. A TLS implementation SHALL NOT be a direct dependency. While io-free, io-proxy and pimalaya-stream are unpublished, they SHALL be taken from git by `[patch.crates-io]` pins on their `coroutine-v2` branches, io-proxy because pimalaya-stream's `net` code needs its branch and a pin does not reach dependents, and deny.toml SHALL allow those git sources.

## REMOVED Requirements
