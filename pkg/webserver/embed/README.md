# pkg/webserver/embed

Embeds the web frontend in `platformd`. With the build tag `platform_web`,
which `make build WITH_WEB=1` adds, `WebFS` serves the files in `dist/`.
`IsEmbedded` returns true only when `dist/` holds more than the `.gitkeep`
placeholder. Without the tag `WebFS` is nil and `IsEmbedded` returns false.

How the files get into `dist/`, and how the build checks them, is in
[docs/web/engineering.md](../../../docs/web/engineering.md).
