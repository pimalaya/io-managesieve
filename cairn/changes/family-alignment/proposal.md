---
cairn: change
id: family-alignment
status: landed
created: 2026-12-06
---

# One API shape across the socket crates

## Why

The owner ruled on io-free's change family-alignment (io-free cairn/changes/family-alignment/proposal.md, section "Owner rulings, 2026-12-06"): io-imap, io-smtp and io-managesieve take one shape, so an application implementing their trait pairs on its own host learns one rule. This change applies the rulings that reach io-managesieve: 3, 3a, 4, 10, 11 and 13.

## What

- Ruling 3: `ManagesieveClientStd::connect` refuses session options naming a network profile other than 0 with the new `ManagesieveClientError::ProfileUnsupported`, before any connection: its `NetHost` holds profile 0 only.
- Ruling 3a: the std client gives its `NetHost` the read timeout with `set_read_timeout` beside the connect and write timeouts, and answers the network requests with `NetHost::answer`; the `timeout.or(read_timeout)` rewrite and the client's own `read_timeout` field go. The `run` docs of both traits say the coroutines read with no deadline of their own and a host sets its own.
- Ruling 4: `Managesieve` embeds `Net(group io_free::net_group)`: `ManagesieveYield::Net(NetYield)` and `ManagesieveOutput::Net(NetOutput)` replace the `Read`, `Write`, `Connect` and `TlsUpgrade` variants, and the vocabulary now holds `NetClose` too. `ManagesieveIo` and `ManagesieveSessionIo` keep naming the requests the coroutines ask, so a vocabulary listing them one by one still runs them. A vocabulary with a group entry has no generated `forward` method nor `Relay` impl: a layer forwards with `NetYield::forward`.
- Ruling 10: the `client` module, its trait pair, `ManagesieveClientError`, `IO` and `HANDLE` compile under the `client` feature, without std; `ManagesieveClientStd`, its options, `connect` and `MANAGESIEVE_READ_TIMEOUT` stay under `std`.
- Ruling 11: the script commands of the traits are named Target_Verb as their coroutines (`script_list`, `script_get`, `script_put`, `script_check`, `script_activate`, `script_delete`, `script_rename`), and every command borrows its arguments (`&str`, `&[u8]`). The protocol verbs keep their names; `authenticate(Sasl, opts)` already was the family's shape.
- Ruling 13: the scripted host of src/coroutine/script.rs takes the family's shape, the same as io-imap's and io-smtp's: `Step` with `Write`, `Read`, `ReadForever`, `Connect`, `ConnectWith`, `TlsUpgrade` and `Fail`, `script`, `run` and `Scripted`.

## Consumers

Himalaya's Sieve host (src/sieve/host.rs) answers the vocabulary and calls the renamed commands: it follows in its own repository.
