// Package anycast decides when gatewayd originates a configured anycast
// prefix (SPEC row anycast-origination).
//
// One Originator owns the prefix: it is the only caller of the routing
// plane's Originate and Withdraw for it, so every withdraw has one author
// and one reason. Each round it judges four gates:
//
//   - the gateway's own attestation verdict, read from the Verifier's
//     verdict log, must affirm (passed, signed baseline) and be fresh;
//   - when permit authorities are configured, a permit signed by one of
//     them must name the prefix and this gateway and be inside its
//     validity window;
//   - route origin validation through the RPKI validator must not judge
//     the prefix and origin ASN Invalid;
//   - every configured health check must pass.
//
// The prefix is withdrawn after FailThreshold consecutive failed rounds and
// re-originated after PassThreshold consecutive passing rounds once
// HoldDown has elapsed since the withdraw. A failed verdict, a missing or
// expired permit and an RPKI-invalid origin fail the round outright and
// withdraw at once, and so does an error reading the permit source or
// validating the origin: neither is ever read as a pass.
//
// The Originator never withdraws as the last announcer it can see: while
// no other announcer of the prefix with an origin RPKI does not judge
// Invalid is visible, a failing gate leaves the prefix announced. The one
// exception is a stale verdict: the Originator never announces on a stale
// verdict. When the Verifier is unreachable the last verdict read is used
// for at most VerifierGrace, and only while that verdict is itself fresh;
// past either bound the verdict is stale, and the prefix is withdrawn even
// as the last announcer.
//
// "Last announcer" is judged from each gateway's own view of the routing
// table in the same round, not agreed between gateways: when several
// gateways fail a gate in one round, each can still see the others and all
// of them can withdraw, leaving no announcer until one passes again.
//
// A routing-plane error is never a reason to withdraw: an Originate that
// fails is retried every round until it succeeds, so a speaker that crashed
// and restarted is re-originated, and ending Run withdraws nothing.
package anycast
