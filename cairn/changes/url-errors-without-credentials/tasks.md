---
cairn: tasks
change: url-errors-without-credentials
---

- [x] `from_url` errors hold scheme, host and port only (`url_location`, as io-imap)
- [x] `session::tests::url_errors_show_scheme_host_and_port_only`, failing on the code before (the error held `https://alice:hunter2@example.org:8443/sieve?token=abc`, checked on 2026-12-06)
- [x] Owner lines of coroutine-v2 and review-fixes ticked
- [x] CHANGELOG, spec folded, log written
