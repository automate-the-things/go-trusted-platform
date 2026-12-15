package anycast

import (
	"crypto/ed25519"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// permitDomain separates permit signatures from every other ed25519
// signature an authority key makes.
const permitDomain = "gtp-anycast-announce-permit-v1"

// Permit authorizes one gateway to originate one prefix inside a validity
// window.
type Permit struct {
	// Prefix is the prefix the holder may originate.
	Prefix netip.Prefix
	// Holder names the gateway the permit is issued to.
	Holder string
	// NotBefore and NotAfter bound the window the permit is valid in.
	NotBefore time.Time
	NotAfter  time.Time
}

// SignedPermit is a Permit with an authority's ed25519 signature over
// Permit.SigningBytes.
type SignedPermit struct {
	Permit    Permit
	Signature []byte
}

// SigningBytes is the canonical encoding an authority signs: the domain,
// the masked prefix, the holder and the window bounds, one per line. Each
// bound is written as Unix seconds and nine digits of nanoseconds
// ("<sec>.<nsec>"), which is one to one over every time.Time, so a signature
// binds the window exactly; verifyPermit also refuses a bound outside the
// years 1970 to 9999.
func (p Permit) SigningBytes() []byte {
	var b strings.Builder
	b.WriteString(permitDomain)
	b.WriteByte('\n')
	b.WriteString(p.Prefix.Masked().String())
	b.WriteByte('\n')
	b.WriteString(p.Holder)
	b.WriteByte('\n')
	writeBound(&b, p.NotBefore)
	b.WriteByte('\n')
	writeBound(&b, p.NotAfter)
	return []byte(b.String())
}

// writeBound writes t as "<Unix seconds>.<nine-digit nanoseconds>".
func writeBound(b *strings.Builder, t time.Time) {
	b.WriteString(strconv.FormatInt(t.Unix(), 10))
	b.WriteByte('.')
	ns := strconv.Itoa(t.Nanosecond())
	b.WriteString(strings.Repeat("0", 9-len(ns)))
	b.WriteString(ns)
}

// boundInRange reports whether t is a window bound verifyPermit accepts: a
// time in the years 1970 to 9999.
func boundInRange(t time.Time) bool {
	y := t.UTC().Year()
	return y >= 1970 && y <= 9999
}

// SignPermit signs p with an authority key.
func SignPermit(p Permit, key ed25519.PrivateKey) SignedPermit {
	return SignedPermit{Permit: p, Signature: ed25519.Sign(key, p.SigningBytes())}
}

// verifyPermit returns why sp does not authorize holder to originate prefix
// at now under one of authorities, or "" when it does. A nil permit, an
// unsigned one and one no authority signed are all refused.
func verifyPermit(sp *SignedPermit, authorities []ed25519.PublicKey, prefix netip.Prefix, holder string, now time.Time) string {
	if sp == nil {
		return "no announce permit held"
	}
	p := sp.Permit
	signed := false
	msg := p.SigningBytes()
	for _, key := range authorities {
		if len(key) == ed25519.PublicKeySize && ed25519.Verify(key, msg, sp.Signature) {
			signed = true
			break
		}
	}
	switch {
	case !signed:
		return "announce permit is not signed by a configured authority"
	case !p.Prefix.IsValid() || p.Prefix.Masked() != prefix.Masked():
		return "announce permit names another prefix"
	case p.Holder == "" || p.Holder != holder:
		return "announce permit names another holder"
	case p.NotBefore.IsZero() || p.NotAfter.IsZero() || !p.NotAfter.After(p.NotBefore):
		return "announce permit has no validity window"
	case !boundInRange(p.NotBefore) || !boundInRange(p.NotAfter):
		return "announce permit has a validity window outside the years 1970 to 9999"
	case now.Before(p.NotBefore):
		return "announce permit is not yet valid"
	case !now.Before(p.NotAfter):
		return "announce permit has expired"
	}
	return ""
}
