# Testing pkg/sdn/netlink

`make test` leaves this package out, because some of its tests need root and
netlink. Run it on its own:

```bash
make test-pkg PKG=./pkg/sdn/netlink/
```

Most tests use mock handles and need no privileges. The others skip unless they
run as root. How the mocks are installed, and where this package sits among the
SDN tests, is in
[docs/sdn/engineering.md](../../../docs/sdn/engineering.md#unit-tests).
