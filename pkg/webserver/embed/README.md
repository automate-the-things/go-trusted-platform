# pkg/webserver/embed

Embeds the web console in `platformd`. With the build tag `webui`, which
`make build WITH_WEBUI=1` adds, `WebFS` serves the files in `dist/` and
`IsEmbedded` returns true. The build stops when `dist/index.html` is missing.
Without the tag `WebFS` is nil and `IsEmbedded` returns false.

Nothing under `dist/` is tracked: copy a built console there first.
`make test-webui` tests the build with a stub console.

How the files get into `dist/`, and how the build checks them, is in
[docs/web/engineering.md](../../../docs/web/engineering.md).
