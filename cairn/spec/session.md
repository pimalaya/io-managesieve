---
cairn: spec
capability: session
status: current
---

# Session

Everything between a bare address and an authenticated session is one composite coroutine, so the ordering and the policy stay reachable from any runtime rather than living inside the std client.

### Requirement: Composite session opener
`session::managesieve_session_open` SHALL run `managesieve_session_connect`, opening the transport, then `managesieve_session_start` on the handle it gave: the greeting, the optional STARTTLS upgrade with a second capability read over TLS, and the SASL exchange. A failure after the connection SHALL leave the handle with the host.

### Requirement: Scheme table
`sieve://` SHALL be plain TCP, `sieves://` implicit TLS and `unix://` a local socket, all defaulting to port 4190, the only port RFC 5804 registers. `sieves` SHALL name the deployments listening for a TLS handshake straight away. RFC 5804 defines no such scheme and registers no port for it, while the PACC discovery draft resolves ManageSieve at 4190 under implicit TLS, so the scheme SHALL be carried and SHALL be documented as unregistered rather than as an invention of this project.

### Requirement: URL host
`ManagesieveSessionTransport::from_url` SHALL hand the host over as a connect call takes it: an IPv6 address without the brackets a URL writes around it, an IPv4 address and a domain as they are.

### Requirement: URL errors without credentials
An error of `ManagesieveSessionTransport::from_url` SHALL show the scheme, host and port of the URL only, never its userinfo, path or query, which may hold credentials: `UrlMissingHost` holds the scheme followed by a colon (`sieve:`), `UrlUnsupportedScheme` the scheme, host and port, then the scheme.

#### Scenario: A password in a URL with the wrong scheme
- GIVEN `https://alice:hunter2@example.org:8443/sieve?token=abc`
- WHEN it is read as a ManageSieve URL
- THEN the error reads ``ManageSieve URL `https://example.org:8443` has unsupported scheme `https` (expected `sieve`, `sieves` or `unix`)``

### Requirement: STARTTLS
STARTTLS on an implicit-TLS transport (`StartTlsOverTls`) or on a local socket (`StartTlsOverUnix`) SHALL fail before a socket is opened. STARTTLS against a server not advertising it SHALL fail rather than carrying on in the clear. The capabilities read before the upgrade SHALL be discarded and re-read afterwards.

### Requirement: Cleartext credentials
A mechanism disclosing a reusable credential, meaning PLAIN, LOGIN, OAUTHBEARER and XOAUTH2, SHALL be refused over a cleartext TCP transport unless `allow_cleartext_auth` is set. This is the configuration RFC 5804 section 5 asks implementations to carry. A local socket and an implicit-TLS transport count as protected, and so does a connection after a STARTTLS upgrade.

### Requirement: No pre-authenticated greeting
Authentication SHALL be skipped only when no mechanism is given, ManageSieve having no PREAUTH greeting. That is what a local socket reaching an already-authenticated proxy wants.

### Requirement: Protocol constants
`default_port` SHALL answer 4190 whatever the scheme, and `default_alpn` SHALL answer an empty list, no ALPN identifier being registered for ManageSieve. Both SHALL stay reachable without the `std` feature, under `client` alone, config layers being what read them.

### Requirement: Network profile and ALPN
`ManagesieveSessionOpenOptions` SHALL carry the `alpn` protocols offered on the TLS session, implicit or after STARTTLS, and the io-free `profile` the connection opens with. The std client's `connect` SHALL take the ALPN list of its TLS options when the session names none, and SHALL fail with `AlpnConflict` before connecting when both are set and differ.
