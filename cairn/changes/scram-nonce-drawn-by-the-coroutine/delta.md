---
cairn: delta
change: scram-nonce-drawn-by-the-coroutine
---

## ADDED Requirements

### Requirement: A SCRAM client nonce left empty is drawn

`managesieve_authenticate` SHALL draw the client nonce of SCRAM credentials left empty before anything is written: 18 bytes asked of the host with io-random's `RandomBytes`, in standard base64, whoever runs it. A host failing to give them SHALL fail the exchange with `ManagesieveAuthenticateError::Random`, nothing written, the connection kept. A nonce given SHALL be sent untouched.

#### Scenario: Each SCRAM profile with no nonce

- GIVEN a host answering random bytes 0, 1, 2 and so on
- WHEN the coroutine runs SCRAM-SHA-1, SCRAM-SHA-256 or SCRAM-SHA-512 credentials whose nonce is empty
- THEN its client-first-message carries `r=AAECAwQFBgcICQoLDA0ODxAR`

## MODIFIED Requirements

### Requirement: Session opening on a catalogue

The AUTHENTICATE coroutine, not the command, SHALL draw a SCRAM nonce left empty, a failing random module failing the opening with `SessionOpen(Authenticate(Random))` once greeted; so SHALL `managesieve_authenticate`.

### Requirement: Client error

`ManagesieveClientError` SHALL hold no `Random` variant.

### Requirement: Vocabulary and bounds

`coroutine::Managesieve` SHALL hold io-random's `RandomBytes`, and `ManagesieveAuthenticateIo` SHALL bound AUTHENTICATE.

### Requirement: SASL features

The AUTHENTICATE coroutine SHALL ask its host the random bytes of a nonce left empty.

## REMOVED Requirements
