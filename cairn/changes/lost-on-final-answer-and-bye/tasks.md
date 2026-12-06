---
cairn: tasks
change: lost-on-final-answer-and-bye
---

- [x] Tests of the final answer, written first and seen failing: a wrong SCRAM server signature and a final SASL response that is not base64 fail saying the server accepted, and lose the connection, the std client refusing the next command unwritten; a NO to AUTHENTICATE keeps the connection (the control, passing before)
- [x] `ManagesieveAuthenticateError::Unverified`, returned by `managesieve_authenticate` for a failure on the OK ending the exchange
- [x] `is_connection_lost` classing every variant of the AUTHENTICATE error by name
- [x] Gate on the first fix before the second starts: fmt, clippy, the six feature sets
- [x] Tests of the BYE, written first and seen failing: a command answered BYE loses the connection and the next one is refused unwritten, for every command and every step of the session opening; a command answered NO keeps it (`a_refusal_read_whole_keeps_the_connection`, already there)
- [x] `is_connection_lost` true for an error carrying a BYE completion; the table test moves its BYE to the lost list
- [x] Docs of `is_connection_lost`, `ConnectionLost`, the client traits, the std client and the send module
- [x] Spec folded (client "Connection lost" modified, authentication "End of exchange" modified), CHANGELOG, log written
