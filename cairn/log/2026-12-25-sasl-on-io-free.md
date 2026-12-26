---
cairn: log
change: sasl-on-io-free
landed: 2026-12-25
---

# SASL on io-free

io-sasl's mechanisms became io-free coroutines: AUTHENTICATE runs them through a pump, one private coroutine dispatching on the credentials in place of an enum of mechanisms. Lines written, replies read and errors are unchanged, no test moved. Capability touched: authentication (names only).
