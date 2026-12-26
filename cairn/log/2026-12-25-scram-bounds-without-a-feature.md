---
cairn: log
change: scram-bounds-without-a-feature
landed: 2026-12-25
---

# SCRAM bounds without a feature

The `scram` feature added a `scram` field to option structs callers build, so a crate enabling it elsewhere in a build broke a literal naming every field. The two bounds are now plain fields, always there, without effect in a build without `scram`.

Capability touched: authentication.
