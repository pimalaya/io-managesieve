---
cairn: change
id: url-errors-without-credentials
status: landed
created: 2026-12-06
---

# URL errors without credentials

## Why

`ManagesieveSessionTransport::from_url` put the whole URL in `UrlMissingHost` and `UrlUnsupportedScheme`, userinfo included, so a `sieve://alice:secret@host` with a typo in its scheme printed the password wherever the error went (a log, a terminal, a bug report). io-imap's `ImapSessionTransport::from_url` shows only the scheme, host and port. Left for the owner by coroutine-v2 and review-fixes, as on master; the reviews of 2026-12-06 raised it again and the controller decided the fix.

## What

- `UrlMissingHost` holds the scheme of the URL (`sieve:`), `UrlUnsupportedScheme` its scheme, host and port (`https://example.org:8443`), never its userinfo, path or query, through a private `url_location` as io-imap's.
- The variants keep their shape (`String`, `(String, String)`); only the text they hold changes.

## Consumers

Applications printing these errors (Himalaya's Sieve configuration) stop printing credentials; nothing to change on their side.
