---
cairn: tasks
change: connect-and-write-deadlines
---

- [x] `connect` sets the read timeout as the `NetHost` connect and write timeouts
- [x] `client::tests::a_silent_tls_peer_fails_the_connect_at_the_read_deadline` and `a_peer_not_reading_fails_a_write_at_the_read_deadline`, the review's two proofs ported; both fail on the code before (still blocked 2 s past a 200 ms deadline, checked on 2026-12-06)
- [x] Docs of `read_timeout` and `MANAGESIEVE_READ_TIMEOUT`, CHANGELOG
- [x] Owner: the review-fixes entry "The read deadline bounds neither the TLS handshake nor writes" closes with this change (ticked there, log 2026-12-06-connect-and-write-deadlines.md)
