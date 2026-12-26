---
cairn: log
change: connect-and-write-deadlines
landed: 2026-12-06
---

# The read deadline bounds the connect, the handshake and writes

`ManagesieveClientStdConnectOptions::read_timeout` bounded reads only: a server accepting the connection and never answering the ClientHello blocked `connect`, and a server that stops reading blocked a large PUTSCRIPT, past the deadline (the fresh review's two proofs, left for the owner in review-fixes). pimalaya-stream's `NetHost` now takes a connect and a write timeout (its change connect-and-write-deadlines), and `ManagesieveClientStd::connect` gives it the read timeout as both: the TCP connect (through a proxy or not), the TLS handshake of `sieves://` and of STARTTLS, and each socket write fail with `TimedOut` once it passed, a write timing out losing the connection as a read does. Each socket operation has the whole timeout, not the connect as a whole; the name resolution and the connect of a Unix-domain socket still wait for ever. Himalaya's Sieve host builds its own `NetHost` and follows in its own repository.

Capabilities moved: client ("Read deadline" modified: the connect, the handshakes and writes bounded too, the docs saying that the timeout applies to each socket operation and that the name resolution and a Unix-domain connect wait for ever).

Verified: `client::tests::a_silent_tls_peer_fails_the_connect_at_the_read_deadline` and `a_peer_not_reading_fails_a_write_at_the_read_deadline`, the review's proofs (`review_a_silent_tls_peer_blocks_connect_past_the_read_deadline`, `review_a_peer_not_reading_blocks_a_write_past_the_read_deadline`) ported, both failing on the code before (still blocked 2 s past a 200 ms deadline, checked on 2026-12-06); docs of `read_timeout` and `MANAGESIEVE_READ_TIMEOUT`, and CHANGELOG, updated. This closes the review-fixes entry "The read deadline bounds neither the TLS handshake nor writes".
