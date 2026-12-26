---
cairn: spec
capability: authentication
status: current
---

# Authentication

RFC 5804 frames every SASL mechanism identically: a mechanism name and a base64 string out, a base64 string back, until the server answers OK. One coroutine therefore serves them all.

### Requirement: One coroutine per protocol, not per mechanism
`rfc5804::authenticate` SHALL frame every mechanism, dispatching on `io_sasl::mechanism::Sasl` in one private coroutine, which it runs through a pump. io-imap and io-smtp carry a module per mechanism because their framing differs per mechanism; this crate's does not, so a module per mechanism would be one file repeated.

Adding a mechanism to io-sasl SHALL cost one arm in that coroutine and one variant in `ManagesieveAuthenticateError`.

### Requirement: Mechanisms refused by name
A mechanism whose exchange is not the standard challenge-response SHALL be refused as `UnsupportedMechanism`, naming it. The two Kerberos relays are those: what they answer is what the caller's own security context produced rather than what the server sent, which takes a request this coroutine does not ask.

### Requirement: Server-first mechanisms
A mechanism whose first exchange is `SaslResponse::Wait` SHALL send its command bare and feed the server's first challenge back. An OK before that challenge SHALL fail the exchange with `UnexpectedOk`, whatever the mechanism would accept: io-sasl's CRAM-MD5 completes on `Done` in any state. LOGIN SHALL be treated as server-first whatever the options say, since RFC 5804 section 2.1 tells servers to reject an initial response for a mechanism that speaks second.

### Requirement: Initial response
`initial_response` SHALL inline the mechanism's first payload with the command. Unlike IMAP, no capability gates it: the ManageSieve grammar carries one unconditionally, so the session opener SHALL turn it on.

### Requirement: End of exchange
The final server data MAY arrive in the `SASL` response code of the OK; it SHALL be decoded and fed to the mechanism before the exchange is closed. The mechanism SHALL then be answered `SaslAnswer::Done`, so one performing mutual authentication refuses an exchange that ended before it verified anything.

A failure of any of the three (data that is not base64, a mechanism refusing the data, a mechanism refusing the end) SHALL fail the exchange with `Unverified`, holding that failure: the server answered OK and holds a session the client did not verify, which no cancellation undoes. `Unverified` SHALL print the message of the failure it holds, then `after the server accepted the exchange`, and SHALL return that failure's source.

#### Scenario: A wrong server signature
- GIVEN a SCRAM exchange whose OK carries a server signature that does not verify
- WHEN the exchange ends
- THEN it fails with `Unverified` holding the mechanism's `ServerSignatureMismatch`, and nothing is written after the client's final message

### Requirement: A SCRAM client nonce left empty is drawn
`managesieve_authenticate` SHALL draw the client nonce of SCRAM credentials left empty (SCRAM-SHA-1, SCRAM-SHA-256 and SCRAM-SHA-512) before anything is written: 18 bytes asked of the host with io-random's `RandomBytes`, in standard base64 (24 characters), whoever runs it (the session opening, the commands, a host pumping it by hand). A host failing to give them SHALL fail the exchange with `ManagesieveAuthenticateError::Random`, nothing written, the connection kept. A nonce given SHALL be sent untouched. An empty nonce SHALL never reach the wire, and SHALL never be refused.

#### Scenario: Each SCRAM profile with no nonce
- GIVEN a host answering random bytes 0, 1, 2 and so on
- WHEN the coroutine runs SCRAM-SHA-1, SCRAM-SHA-256 or SCRAM-SHA-512 credentials whose nonce is empty
- THEN its client-first-message carries `r=AAECAwQFBgcICQoLDA0ODxAR`

### Requirement: SCRAM iteration bounds
`ManagesieveAuthenticateOptions` SHALL carry `scram_min_iterations` and `scram_max_iterations` to every SCRAM profile, and `ManagesieveSessionOpenOptions` SHALL hand its own to the exchange the session runs. Both fields exist whatever the features, so that a feature enabled elsewhere in a build adds no field to a literal, and `None` SHALL be io-sasl's default. A server announcing an iteration count outside those bounds SHALL fail the exchange with the mechanism's error, through the cancellation below, before any key is derived.

### Requirement: Cancellation
When a mechanism refuses what the server said, the coroutine SHALL send the `"*"` string RFC 5804 section 2.1 gives clients, read the reply and discard it, then report the mechanism's failure. A caller is left with a session it can keep using rather than a stream out of step with its server. A `"*"` not written, or a reply not read whole, SHALL fail with `CancelFailed`, carrying the mechanism's failure and the cause, the stream being out of step.

### Requirement: Credentials in memory
`ManagesieveAuthenticateCommand` SHALL hold its initial response as a `SecretBox<[u8]>`, and the exchange SHALL hold a mechanism payload awaiting its challenge the same way, so that neither prints through `Debug` and both are zeroised when dropped. The bytes handed to the host in a write request are the host's.

### Requirement: Capability refresh
`ensure_capabilities` SHALL issue a `CAPABILITY` command after a successful exchange, since a server may change OWNER, LANGUAGE and MAXREDIRECTS per user. The coroutine SHALL NOT read a capability response it was not promised: RFC 5804 requires one only when a SASL security layer was negotiated, and no mechanism here negotiates one.
