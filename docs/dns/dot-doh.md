# DNS over TLS / DNS over HTTPS

> **Status: REFERENCE** · Last verified: 2026-12-23
> DNS over TLS and DNS over HTTPS are not implemented.

The platform DNS server does not support DNS over TLS (DoT, RFC 7858) or DNS over
HTTPS (DoH, RFC 8484). There is no listener, configuration key or command for
either one.

## What the Server Provides

| Path | Transport |
|------|-----------|
| Public listener | Plain DNS over UDP and TCP, port 8053 by default (`DefaultPublicPort`) |
| Internal listener | Plain DNS over UDP and TCP, port 9053 by default (`DefaultInternalPort`) |
| Queries to `forwarders` | Plain DNS to the configured addresses |

Queries and answers are not encrypted on any of these paths. Someone who can
observe the network between a client and the server can read them. To protect
them, carry DNS traffic inside an encrypted tunnel that you manage, or put a
separate DoT or DoH proxy in front of the listeners.

## See Also

- [Configuration](configuration.md) - Listener ports and forwarders
- [DNS Security](security.md) - Access controls of the DNS server
- [Operations](operations.md) - Running and checking the server
