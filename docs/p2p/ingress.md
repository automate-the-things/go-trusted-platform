# P2P network — Anycast ingress

> **Status: NORMATIVE** · Scope: row `anycast-ingress` (`future`) · Last verified: 2026-12-09
> Conflicts with this document are defects. Fix them here first.
> Design only. Public repositories never carry the company's ASN, its allocated networks, host names or addresses; this page describes them and never writes them.

---

## 1. What exists

- The company holds its own ASN and allocated IPv4 and IPv6 networks, announced
  from company sites. That routing is done outside the platform today.
- `gatewayd` embeds a BGP speaker ([BGP](../sdn/bgp/architecture.md)). It originates
  EVPN routes for the overlay, but no transit prefix, and has no health-based
  withdraw.
- `NewRPKIValidator` in `pkg/sdn/bgp/rpki.go` has no production caller.
- The QUIC library enforces the anti-amplification limit and can require a
  Retry token; no platform listener requires one. It has no server
  preferred-address hand-off.

## 2. Address plan and what runs on anycast

- The allocated IPv4 network is the anycast service prefix.
- The allocated IPv6 network is split into an anycast part, one unicast part
  per site, and node addresses.
- On anycast: DNS, directory bootstrap, device first contact, account creation
  and the API front door's first request.
- On a site's unicast address: every long-lived session (device sessions,
  administrator sessions, Raft between nodes).
- At stages 0 to 2 only company sites announce. Operators announcing the
  network's prefix is outside committed scope until a routing-registry and
  legal review.

## 3. From anycast to a site address

1. The client opens a QUIC connection to the anycast address.
2. The gateway answers the request. For anything that needs a long session it
   returns a `site-referral` ([contract.md](contract.md)): the site's unicast
   addresses and a validity period, signed with the gateway's admission
   identity.
3. The client verifies the referral, opens a new connection to a listed
   address, and closes the anycast connection.
4. If a route change sends the anycast connection to another site, the
   connection fails and the client starts again at step 1. Every anycast
   exchange is idempotent, so a repeat is safe.

- Address validation: a listener under load requires a Retry token. Tokens are
  valid only at the issuing site; a token from another site counts as absent and
  costs one more round trip. No token key is shared between sites.
- A referral that fails verification or has expired is discarded and the
  client starts again at step 1.

## 4. Announce and withdraw

A site originates the anycast prefix only while it is healthy and attested,
reusing the pattern that admits and revokes overlay endpoints on a fresh verdict
(`VTEPAdmitter` in `pkg/sdn/gateway/vtep_admission.go`).

| Rule | Behaviour |
|---|---|
| Health | The listeners answer, the site's control plane is reachable, the site's attestation verdict passes |
| Hysteresis | Withdraw after a governed number of consecutive failed checks; re-announce only after a governed number of passes and a minimum hold-down |
| Floor | A site that sees no other announcer of the prefix keeps announcing; the last announcer is never withdrawn by health |
| Verifier or log unreachable | Not a failure. The site keeps announcing on its last passing verdict until the governed grace window passes. Only a rejected verdict withdraws at once |
| Process crash | A crash of the BGP service withdraws no route; the one process that owns routing state performs every withdraw ([gateway-supervisor](../gateway/supervisor.md)) |

## 5. Routing security

- Route origin authorisations with exact maximum lengths, so a more-specific
  hijack is invalid. The platform wires `pkg/sdn/bgp/rpki.go` into the speaker
  for its own route validation.
- A hijacker can drop traffic but not impersonate a service: every service
  authenticates with a network CA certificate.

## 6. Denial of service

- All IPv4 anycast services share one prefix, so blackholing that prefix
  upstream takes the whole network off the internet. It is never requested.
  Mitigation is filtering at each site and the limits below.
- First contact is unauthenticated and costs a signature check and a directory
  lookup. A listener validates the address and checks the size limits before
  either.
- Pre-authentication limits per client address use go-qrdb's `rate-limit`
  mechanism, configured in the transport that owns each listener.
- Per-identity limits apply after authentication. All limits are governed
  parameters; their first values are set in each owning project's engineering page from the stage 0 load tests and then voted onto the governed list.

## 7. Bootstrap and reachability

- Bootstrap has two paths: the anycast address, and a signed list of site
  unicast addresses shipped in every image and refreshed in every signed
  configuration. A client uses the list when anycast fails.
- A node without a public address gets one from the IPv6 node range, tunnelled
  from a company site, which gives Raft its pairwise UDP path without hole
  punching. The tunnel protocol, its packet size and the per-site capacity are
  set in the `anycast-ingress` engineering page before stage 1. A node with no
  IPv6 path at all is not admitted as a cell host.

## 8. Work in the platform

- Prefix origination from `gatewayd`'s speaker, with the withdraw rules in §4.
- The site referral and the client's hand-off.
- Required address validation on the public listeners.
- The gateway role check ([roles-and-score.md](roles-and-score.md)).
