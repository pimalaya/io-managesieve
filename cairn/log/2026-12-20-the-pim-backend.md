---
cairn: log
change: the-pim-backend
landed: 2026-12-20
---

# The io-pim backend

The feature `pim` adds the module `pim`: `ManagesievePimConfig` implements io-pim's backend, its session opened by `managesieve_session_connect` then `managesieve_session_start` (a refused authentication coded `Secret`, any other failure `Session`, the stream closed), kept alive by NOOP and closed by LOGOUT, and it declares no capability. io-pim-backends holds it as `Backend::Sieve`.

- Spec: packaging.md, the `pim` feature and the optional `io-pim` dependency.
