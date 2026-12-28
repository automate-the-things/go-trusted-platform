# Web console embedding

This package holds the web console of `platformd`. The build tag `webui` decides
whether there is one:

| File | Build tag | Contents |
|---|---|---|
| `embed.go` | `!webui` | `WebFS` is nil: the headless build |
| `embed_web.go` | `webui` | `WebFS` is the bundle in `dist/`, embedded |

The console is built in the trusted-platform-console repository. `dist/` holds
its static export, with `index.html` at the top, and is not tracked by git.

```bash
make build                 # headless
make build WITH_WEBUI=1    # with the console in dist/
```

A `webui` build does not compile without a console. The compiler reports
`pattern all:dist` when `dist/` is missing or empty, and
`pattern dist/index.html: no matching files found` when it holds no page.

`make test-webui` tests the `webui` build in a copy of the tree with a stub
bundle, so it needs no console.
