---
cairn: change
id: connect-and-write-deadlines
status: landed
created: 2026-12-06
---

# The read deadline bounds the connect, the handshake and writes

## Why

`ManagesieveClientStdConnectOptions::read_timeout` bounded reads only: a server accepting the connection and never answering the ClientHello blocked `connect`, and a server that stops reading blocked a large PUTSCRIPT, past the deadline (the review's `review_a_silent_tls_peer_blocks_connect_past_the_read_deadline` and `review_a_peer_not_reading_blocks_a_write_past_the_read_deadline`, left for the owner in review-fixes). pimalaya-stream's `NetHost` now takes a connect and a write timeout (its change connect-and-write-deadlines).

## What

- `ManagesieveClientStd::connect` gives its `NetHost` the read timeout as connect and write timeouts: the TCP connect (through a proxy or not), the TLS handshake of `sieves://` and of STARTTLS, and each socket write fail with `TimedOut` once it passed. A write timing out loses the connection, as a read does.
- The docs of `read_timeout` and `MANAGESIEVE_READ_TIMEOUT`, and the CHANGELOG line, no longer say "reads only"; each socket operation has the whole timeout, not the connect as a whole, and the name resolution and the connect of a Unix-domain socket still wait for ever.

## Consumers

Himalaya's Sieve host builds its own `NetHost` and follows in its own repository.
