# Firmware Configuration

> **Status: REFERENCE** · Scope: pointers to the pages that hold the configuration · Last verified: 2026-12-23

The feature has one configuration section, `secure-boot:`
(`SecureBootConfig`, `pkg/installer/types.go`), with the keys `enabled`,
`enforce`, `resign-mode`, `pk`, `kek` and `db`.
[secure-boot.md](secure-boot.md#configuration-model) describes each key and gives
a complete example; [engineering.md](engineering.md) states the validation rules.

There is no `firmware:` or `ota:` section.
