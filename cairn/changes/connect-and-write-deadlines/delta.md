---
cairn: delta
change: connect-and-write-deadlines
---

## ADDED Requirements

## MODIFIED Requirements

### Requirement: Read deadline
`ManagesieveClientStdConnectOptions::read_timeout` SHALL bound every read of the std client, `MANAGESIEVE_READ_TIMEOUT` (60 s) by default, `None` waiting for ever; a read past it SHALL fail the command with the host's `TimedOut` and lose the connection. It SHALL bound as well, as the connect and write timeouts of the client's `NetHost`, the connect (through a proxy or not), the TLS handshake of the connect and of STARTTLS, and each socket write: a server accepting the connection and never answering the ClientHello SHALL fail the connect with `TimedOut`, and a server that stops reading SHALL fail the write with `TimedOut` and lose the connection. The timeout SHALL apply to each socket operation (the TCP connect to each resolved address, each read or write of a proxy or TLS handshake, each write), not to the connect or the command as a whole. The name resolution and the connect of a Unix-domain socket wait for ever, and the docs SHALL say so.

## REMOVED Requirements
