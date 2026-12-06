---
cairn: delta
change: url-errors-without-credentials
---

## ADDED Requirements

### Requirement: URL errors without credentials
An error of `ManagesieveSessionTransport::from_url` SHALL show the scheme, host and port of the URL only, never its userinfo, path or query, which may hold credentials: `UrlMissingHost` holds the scheme, `UrlUnsupportedScheme` the scheme, host and port, then the scheme.

#### Scenario: A password in a URL with the wrong scheme
- GIVEN `https://alice:hunter2@example.org:8443/sieve?token=abc`
- WHEN it is read as a ManageSieve URL
- THEN the error reads ``ManageSieve URL `https://example.org:8443` has unsupported scheme `https` (expected `sieve`, `sieves` or `unix`)``

## MODIFIED Requirements

## REMOVED Requirements
