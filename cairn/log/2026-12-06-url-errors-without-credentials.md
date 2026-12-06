---
cairn: log
change: url-errors-without-credentials
landed: 2026-12-06
---

# URL errors without credentials

`ManagesieveSessionTransport::from_url` put the whole URL, userinfo included, in `UrlMissingHost` and `UrlUnsupportedScheme`, so a URL with a password and a wrong scheme printed the password with the error. Its errors now hold the scheme, host and port only, as io-imap's do: `UrlMissingHost` the scheme, `UrlUnsupportedScheme` the scheme, host and port, then the scheme. The variants keep their shape. This closes the owner lines of coroutine-v2 and review-fixes on `from_url` errors.

Capabilities moved: session (added "URL errors without credentials").

Verified: `session::tests::url_errors_show_scheme_host_and_port_only` failed on the code before (the error held the whole URL, checked on 2026-12-06) and passes now.
