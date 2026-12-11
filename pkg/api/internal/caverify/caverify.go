// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

// Package caverify holds the certificate verification decisions every CA
// transport (daemon gRPC, REST, QUIC, pkg/api/grpc) shares, so one
// certificate gets one verdict whichever transport asks (docs/SPEC.md: the
// same operation answers the same on every transport).
//
// Two decisions live here:
//
//   - KeyUsages: the extended key usages a chain must permit, so a leaf
//     verifies for any purpose it names only when every issuer above it
//     permits that same purpose.
//   - RevocationStatus: the revocation verdict from the CA's own lookup and
//     the record the issuing CA persisted through its per-CA object store,
//     failing closed when no source answered.
package caverify

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"time"

	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
)

// ErrRevocationUndetermined is returned when no revocation source answered,
// or one failed and none found the certificate revoked. A verify must not
// report Valid on it.
var ErrRevocationUndetermined = errors.New("revocation status could not be determined")

// usageSet is a set of extended key usages keyed so a usage crypto/x509
// names (ExtKeyUsage) and one it does not (UnknownExtKeyUsage, such as the
// TCG tcg-kp-EKCertificate OID) compare alike. A nil usageSet means any usage.
type usageSet map[string]struct{}

// usagesOf returns cert's extended key usages, or nil (any usage) when
// cert names none or names anyExtendedKeyUsage, the way crypto/x509 reads
// an issuer's EKU extension as a constraint on the chain below it.
func usagesOf(cert *x509.Certificate) usageSet {
	if len(cert.ExtKeyUsage) == 0 && len(cert.UnknownExtKeyUsage) == 0 {
		return nil
	}
	set := make(usageSet, len(cert.ExtKeyUsage)+len(cert.UnknownExtKeyUsage))
	for _, u := range cert.ExtKeyUsage {
		if u == x509.ExtKeyUsageAny {
			return nil
		}
		set[fmt.Sprintf("eku:%d", u)] = struct{}{}
	}
	for _, oid := range cert.UnknownExtKeyUsage {
		set["oid:"+oid.String()] = struct{}{}
	}
	return set
}

// chainPermitsLeafUsage reports whether some usage the leaf names is
// permitted by every issuer in chain (chain[0] is the leaf). Unlike
// x509.VerifyOptions.KeyUsages it counts usages crypto/x509 does not name,
// so a TPM endorsement certificate whose only usage is a TCG OID verifies
// under issuers that permit it and fails under issuers that do not.
func chainPermitsLeafUsage(chain []*x509.Certificate) bool {
	if len(chain) == 0 {
		return false
	}
	remaining := usagesOf(chain[0])
	for _, issuer := range chain[1:] {
		allowed := usagesOf(issuer)
		if allowed == nil {
			continue
		}
		if remaining == nil {
			remaining = make(usageSet, len(allowed))
			for u := range allowed {
				remaining[u] = struct{}{}
			}
			continue
		}
		for u := range remaining {
			if _, ok := allowed[u]; !ok {
				delete(remaining, u)
			}
		}
		if len(remaining) == 0 {
			return false
		}
	}
	return true
}

// RecordStore reads a CA's persisted objects. The per-CA object store the
// CA writes through (pkg/store/object.ObjStoreAdapter) satisfies it.
type RecordStore interface {
	Exists(ctx context.Context, key string) (bool, error)
}

// StoreFor returns the object store the CA with common name cn writes its
// records to.
type StoreFor func(cn string) RecordStore

// StoresFrom returns the locator over the CA SDK's own per-CA object store
// factory: the factory the platform hands the CA (App.CAObjectStores), so the
// lookup opens exactly the store the CA writes its revocation records to and
// never rebuilds the CA's store layout here. It returns nil for a nil factory.
// A factory error, a nil store or a store that cannot answer Exists yields a
// nil RecordStore, which recordSource reports as undetermined.
func StoresFrom(factory quicbaasca.ObjectStoreFactoryFunc) StoreFor {
	if factory == nil {
		return nil
	}
	return func(cn string) RecordStore {
		store, err := factory(cn)
		if err != nil || store == nil {
			return nil
		}
		records, ok := any(store).(RecordStore)
		if !ok {
			return nil
		}
		return records
	}
}

// revocationRecordKey is the key, relative to the issuing CA's object store,
// of the record go-xkms's CA writes when it revokes serial: go-xkms's
// revocationKey(serial) with ".json" appended (pkg/ca/ca_extensions.go:635
// and :712, both unexported upstream, so no SDK call returns it).
// TestCAVerify_RecordLookupFindsRealCARevocation in
// pkg/api/daemon pins it against a record a real go-xkms CA wrote.
func revocationRecordKey(serial *big.Int) string {
	return fmt.Sprintf("revocations/%s.json", serial.Text(10))
}

// Source answers whether cert, issued by the issuer a Resolver matched, is
// revoked. An error means the answer could not be determined.
type Source func(ctx context.Context, cert *x509.Certificate) (bool, error)

// Resolver returns the authoritative revocation source for certificates
// issuer signed, or nil when the platform holds none for that issuer (an
// external root a caller supplied, for example).
type Resolver func(issuer *x509.Certificate) Source

// PlatformCA is the slice of the CA SDK contract verification reads: the
// platform's trust anchors. The issuing CA's revocation answers are read
// through the optional IsRevoked and CRL methods of the same SDK contract.
type PlatformCA interface {
	TrustedRoot() (*x509.Certificate, error)
	TrustedIntermediate() (*x509.Certificate, error)
}

type caCertificater interface {
	CACertificate() (*x509.Certificate, error)
}

type revokedChecker interface {
	IsRevoked(serial *big.Int) (bool, error)
}

type crlPublisher interface {
	CRL(ctx context.Context) ([]byte, error)
}

// issuingCertificate is the certificate the platform's CA signs with: its
// CACertificate, else its intermediate, else its root.
func issuingCertificate(ca PlatformCA) *x509.Certificate {
	if c, ok := ca.(caCertificater); ok {
		if cert, err := c.CACertificate(); err == nil && cert != nil {
			return cert
		}
	}
	if cert, err := ca.TrustedIntermediate(); err == nil && cert != nil {
		return cert
	}
	if cert, err := ca.TrustedRoot(); err == nil && cert != nil {
		return cert
	}
	return nil
}

// PlatformResolver resolves revocation sources for the platform's own CA
// certificates only, matched by their certificate bytes and never by name:
//
//   - certificates the issuing CA signed are answered through the CA SDK
//     contract: its IsRevoked lookup and its published, signature-checked
//     CRL, which survives a restart that the in-memory lookup does not;
//   - certificates the platform's root or intermediate signed when that CA is
//     not the issuing CA are answered from the revocation records it
//     persisted (stores, may be nil).
//
// Every other issuer has no authoritative source and resolves to nil.
func PlatformResolver(ca PlatformCA, stores StoreFor) Resolver {
	if ca == nil {
		return func(*x509.Certificate) Source { return nil }
	}
	issuing := issuingCertificate(ca)
	var held []*x509.Certificate
	if cert, err := ca.TrustedRoot(); err == nil && cert != nil {
		held = append(held, cert)
	}
	if cert, err := ca.TrustedIntermediate(); err == nil && cert != nil {
		held = append(held, cert)
	}
	return func(issuer *x509.Certificate) Source {
		if issuer == nil {
			return nil
		}
		if issuing != nil && bytes.Equal(issuer.Raw, issuing.Raw) {
			return issuingCASource(ca, stores, issuing)
		}
		for _, c := range held {
			if bytes.Equal(issuer.Raw, c.Raw) {
				return recordSource(stores, issuer)
			}
		}
		return nil
	}
}

// issuingCASource answers from the CA's IsRevoked and its CRL: revoked when
// either lists the certificate, undetermined when either fails or neither
// is available.
func issuingCASource(ca PlatformCA, stores StoreFor, issuer *x509.Certificate) Source {
	record := recordSource(stores, issuer)
	return func(ctx context.Context, cert *x509.Certificate) (bool, error) {
		var failures []error
		// Only a durable source can clear a certificate: the revocation
		// record the CA SDK writes to the issuing CA's own object store,
		// and a published CRL, both survive a reload. An in-memory IsRevoked
		// negative does not (a serial revoked before a reload reads as not
		// revoked), so it may report revoked but never counts as an answer.
		durable := false
		inMemory := false
		if stores != nil {
			revoked, err := record(ctx, cert)
			switch {
			case err != nil:
				failures = append(failures, err)
			case revoked:
				return true, nil
			default:
				durable = true
			}
		}
		if c, ok := ca.(revokedChecker); ok {
			revoked, err := c.IsRevoked(cert.SerialNumber)
			switch {
			case err != nil:
				failures = append(failures, fmt.Errorf("ca lookup: %w", err))
			case revoked:
				return true, nil
			default:
				inMemory = true
			}
		}
		if c, ok := ca.(crlPublisher); ok {
			revoked, published, err := crlLists(ctx, c, issuer, cert.SerialNumber)
			switch {
			case err != nil:
				failures = append(failures, fmt.Errorf("ca crl: %w", err))
			case revoked:
				return true, nil
			case published:
				durable = true
			}
		}
		if len(failures) > 0 {
			return false, errors.Join(failures...)
		}
		if !durable {
			if inMemory {
				return false, errors.New("no durable revocation source answered")
			}
			return false, errors.New("the issuing CA offers no revocation lookup")
		}
		return false, nil
	}
}

// crlLists reports whether the CA's published CRL lists serial. published is
// false when the CA has no CRL yet (an empty answer). A CRL past its
// NextUpdate is an error: it cannot say the certificate is not revoked.
func crlLists(ctx context.Context, c crlPublisher, issuer *x509.Certificate, serial *big.Int) (revoked, published bool, err error) {
	der, err := c.CRL(ctx)
	if err != nil {
		return false, false, err
	}
	if len(der) == 0 {
		return false, false, nil
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		return false, false, fmt.Errorf("parse: %w", err)
	}
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		return false, false, fmt.Errorf("signature: %w", err)
	}
	for _, entry := range crl.RevokedCertificateEntries {
		if entry.SerialNumber != nil && entry.SerialNumber.Cmp(serial) == 0 {
			return true, true, nil
		}
	}
	// Absence from the list is evidence of good standing only while the
	// CRL is in force: from ThisUpdate up to a NextUpdate it must carry.
	// Past NextUpdate a revocation since then would not be on it; with no
	// NextUpdate it never goes stale; before ThisUpdate it is not yet issued.
	now := time.Now()
	switch {
	case crl.NextUpdate.IsZero():
		return false, false, errors.New("no next update: the CRL has no freshness bound")
	case now.Before(crl.ThisUpdate):
		return false, false, fmt.Errorf("not yet in force: this update is %s", crl.ThisUpdate.UTC().Format(time.RFC3339))
	case now.After(crl.NextUpdate):
		return false, false, fmt.Errorf("stale: next update was %s", crl.NextUpdate.UTC().Format(time.RFC3339))
	}
	return false, true, nil
}

// recordSource answers from the revocation record issuer's CA persisted.
func recordSource(stores StoreFor, issuer *x509.Certificate) Source {
	return func(ctx context.Context, cert *x509.Certificate) (bool, error) {
		if stores == nil {
			return false, fmt.Errorf("no object store for CA %q", issuer.Subject.CommonName)
		}
		store := stores(issuer.Subject.CommonName)
		if store == nil {
			return false, fmt.Errorf("no object store for CA %q", issuer.Subject.CommonName)
		}
		exists, err := store.Exists(ctx, revocationRecordKey(cert.SerialNumber))
		if err != nil {
			return false, fmt.Errorf("revocation record lookup: %w", err)
		}
		return exists, nil
	}
}

// chainRevocation checks every certificate of chain but its trust anchor
// against the source of the certificate that issued it.
func chainRevocation(ctx context.Context, chain []*x509.Certificate, resolve Resolver) (bool, error) {
	// A lookup that fails does not end the walk: a later issuer's
	// definitive record (the root revoking the intermediate) still
	// decides. The chain is undetermined only when none revokes.
	var failures []error
	for i := 0; i+1 < len(chain); i++ {
		cert, issuer := chain[i], chain[i+1]
		if cert.SerialNumber == nil {
			failures = append(failures, fmt.Errorf("certificate %q has no serial", cert.Subject.CommonName))
			continue
		}
		var source Source
		if resolve != nil {
			source = resolve(issuer)
		}
		if source == nil {
			failures = append(failures, fmt.Errorf("no authoritative revocation source for issuer %q", issuer.Subject.CommonName))
			continue
		}
		revoked, err := source(ctx, cert)
		if err != nil {
			failures = append(failures, fmt.Errorf("serial %s: %w", cert.SerialNumber.Text(10), err))
			continue
		}
		if revoked {
			return true, nil
		}
	}
	return false, errors.Join(failures...)
}

// chainsRevocation decides revocation over the verified chains: not revoked
// when at least one chain has no revoked certificate and every answer on it
// was determined; revoked when no chain passes and one has a revoked
// certificate; otherwise ErrRevocationUndetermined. passing is the index
// of the chain that passed, -1 when none did.
func chainsRevocation(ctx context.Context, chains [][]*x509.Certificate, resolve Resolver) (revoked bool, passing int, err error) {
	if len(chains) == 0 {
		return false, -1, fmt.Errorf("%w: no verified chain", ErrRevocationUndetermined)
	}
	var failures []error
	for i, chain := range chains {
		r, cerr := chainRevocation(ctx, chain, resolve)
		switch {
		case cerr != nil:
			failures = append(failures, cerr)
		case r:
			revoked = true
		default:
			return false, i, nil
		}
	}
	if revoked {
		return true, -1, nil
	}
	return false, -1, fmt.Errorf("%w: %w", ErrRevocationUndetermined, errors.Join(failures...))
}

// ParseTrustedRoots parses caller-supplied trust anchors. Each entry is a
// DER certificate or PEM text holding one or more CERTIFICATE blocks (the
// SDK's documented format, base64-encoded on the wire). A malformed entry is
// an error, never silently dropped.
func ParseTrustedRoots(entries [][]byte) ([]*x509.Certificate, error) {
	var roots []*x509.Certificate
	for i, entry := range entries {
		trimmed := bytes.TrimSpace(entry)
		if !bytes.HasPrefix(trimmed, []byte("-----BEGIN")) {
			cert, err := parseTrustedRoot(i, entry)
			if err != nil {
				return nil, err
			}
			roots = append(roots, cert)
			continue
		}
		rest := trimmed
		found := 0
		for len(bytes.TrimSpace(rest)) > 0 {
			block, next, err := decodePEMAtBoundary(rest)
			if err != nil {
				return nil, fmt.Errorf("trusted root %d: %w", i, err)
			}
			rest = next
			if block.Type != "CERTIFICATE" {
				return nil, fmt.Errorf("trusted root %d: PEM block %q is not a CERTIFICATE", i, block.Type)
			}
			cert, err := parseTrustedRoot(i, block.Bytes)
			if err != nil {
				return nil, err
			}
			roots = append(roots, cert)
			found++
		}
		if found == 0 {
			return nil, fmt.Errorf("trusted root %d: no certificate", i)
		}
	}
	return roots, nil
}

// decodePEMAtBoundary decodes the PEM block that starts at data, after
// leading whitespace only. pem.Decode searches forward for a decodable
// block, so a malformed block, or stray text, ahead of a valid one would
// otherwise be skipped without a word.
func decodePEMAtBoundary(data []byte) (*pem.Block, []byte, error) {
	data = bytes.TrimLeft(data, " \t\r\n")
	begin := []byte("-----BEGIN")
	if !bytes.HasPrefix(data, begin) {
		return nil, nil, errors.New("malformed PEM: text outside a PEM block")
	}
	block, rest := pem.Decode(data)
	if block == nil {
		return nil, nil, errors.New("malformed PEM")
	}
	consumed := len(data) - len(rest)
	if later := bytes.Index(data[len(begin):], begin); later >= 0 && len(begin)+later < consumed {
		// The decoded block began at a later BEGIN line: the one at the
		// boundary did not decode.
		return nil, nil, errors.New("malformed PEM block")
	}
	return block, rest, nil
}

// parseTrustedRoot parses one DER anchor and refuses an end-entity
// certificate: a leaf that anchors itself verifies as a one-certificate
// chain, which carries no issuer to ask about its revocation.
func parseTrustedRoot(i int, der []byte) (*x509.Certificate, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("trusted root %d: %w", i, err)
	}
	if !cert.BasicConstraintsValid || !cert.IsCA {
		return nil, fmt.Errorf("trusted root %d: %q is not a CA certificate", i, cert.Subject.CommonName)
	}
	return cert, nil
}

// Request is one certificate verification.
type Request struct {
	Cert             *x509.Certificate
	TrustedRoots     []*x509.Certificate
	VerifyExpiration bool
	VerifyRevocation bool
}

// Result is the verdict every transport reports.
type Result struct {
	Valid    bool
	Revoked  bool
	Chain    []string
	Errors   []string
	Warnings []string
	// RevocationErr is why revocation was undetermined, for the server log.
	RevocationErr error
}

// Chains returns cert's verified chains to the platform CA's root (through
// its intermediate) or to one of extraRoots, keeping only chains on which
// every issuer permits a usage the leaf names. crypto/x509 is asked for any
// usage and the usages are checked here, per chain, so the TCG OIDs it
// cannot request (tcg-kp-EKCertificate and the like) are counted too.
func Chains(ca PlatformCA, extraRoots []*x509.Certificate, cert *x509.Certificate) ([][]*x509.Certificate, error) {
	return chainsAt(ca, extraRoots, cert, time.Now())
}

// chainsAt is Chains with the validation time given.
func chainsAt(ca PlatformCA, extraRoots []*x509.Certificate, cert *x509.Certificate, at time.Time) ([][]*x509.Certificate, error) {
	roots := x509.NewCertPool()
	intermediates := x509.NewCertPool()
	if ca != nil {
		if root, err := ca.TrustedRoot(); err == nil && root != nil {
			roots.AddCert(root)
		}
		if inter, err := ca.TrustedIntermediate(); err == nil && inter != nil {
			intermediates.AddCert(inter)
		}
	}
	for _, root := range extraRoots {
		// Only a CA anchors a chain: an end-entity certificate trusted
		// as itself would verify alone, with no issuer to consult.
		if root == nil || !root.BasicConstraintsValid || !root.IsCA {
			continue
		}
		roots.AddCert(root)
	}
	all, err := cert.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   at,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, err
	}
	var chains [][]*x509.Certificate
	for _, chain := range all {
		if chainPermitsLeafUsage(chain) {
			chains = append(chains, chain)
		}
	}
	if len(chains) == 0 {
		return nil, x509.CertificateInvalidError{Cert: cert, Reason: x509.IncompatibleUsage}
	}
	return chains, nil
}

// timeFailedPlatformChains returns the chains of cert to the platform CA
// (no caller-supplied roots) at a time inside cert's validity window, when
// chain validation failed only on time. Any other failure returns nil.
//
// The time is the latest instant, no later than now, at which cert and
// the platform certificates above it were all valid: a leaf that outlived
// its issuer is checked while the issuer still was. Each candidate chain
// shape (issued by the intermediate, issued by the root) has its own
// overlapping interval; the first that validates wins.
func timeFailedPlatformChains(ca PlatformCA, cert *x509.Certificate, verifyErr error) [][]*x509.Certificate {
	var invalid x509.CertificateInvalidError
	if ca == nil || !errors.As(verifyErr, &invalid) || invalid.Reason != x509.Expired {
		return nil
	}
	var root, inter *x509.Certificate
	if r, err := ca.TrustedRoot(); err == nil {
		root = r
	}
	if i, err := ca.TrustedIntermediate(); err == nil {
		inter = i
	}
	candidates := [][]*x509.Certificate{{cert}, {cert, inter, root}, {cert, root}}
	tried := make(map[time.Time]bool)
	for _, certs := range candidates {
		at, ok := overlapEnd(certs)
		if !ok || tried[at] {
			continue
		}
		tried[at] = true
		if chains, err := chainsAt(ca, nil, cert, at); err == nil {
			return chains
		}
	}
	return nil
}

// overlapEnd returns the latest instant, no later than now, inside the
// validity window of every non-nil certificate of certs, and false when
// the windows do not overlap.
func overlapEnd(certs []*x509.Certificate) (time.Time, bool) {
	lo, hi := time.Time{}, time.Now()
	for _, c := range certs {
		if c == nil {
			continue
		}
		if c.NotBefore.After(lo) {
			lo = c.NotBefore
		}
		if c.NotAfter.Before(hi) {
			hi = c.NotAfter
		}
	}
	if hi.Before(lo) {
		// Only cert's own window: keep the old clamp so a not-yet-valid
		// certificate is still checked at its NotBefore.
		if len(certs) == 1 {
			return lo, true
		}
		return time.Time{}, false
	}
	return hi, true
}

// platformAnchoredChains extends every chain that ends at a platform-issued
// CA certificate (a caller-supplied anchor such as the platform
// intermediate, or the target itself) with the chain the platform CA alone
// builds for that anchor, so the anchor's issuer is asked about it too: a
// supplied trust anchor never hides the platform's revocation of it. A
// chain whose anchor the platform CA does not issue is kept as it is.
func platformAnchoredChains(ca PlatformCA, chains [][]*x509.Certificate) []anchoredChain {
	out := make([]anchoredChain, 0, len(chains))
	if ca == nil {
		for _, c := range chains {
			out = append(out, anchoredChain{trust: c, revocation: c})
		}
		return out
	}
	type above struct {
		paths [][]*x509.Certificate
		err   error
	}
	seen := make(map[*x509.Certificate]above)
	for _, c := range chains {
		if len(c) == 0 {
			continue
		}
		anchor := c[len(c)-1]
		ext, ok := seen[anchor]
		if !ok {
			ext.paths, ext.err = platformPathsAbove(ca, anchor)
			seen[anchor] = ext
		}
		if ext.err != nil {
			out = append(out, anchoredChain{trust: c, err: ext.err})
			continue
		}
		if len(ext.paths) == 0 {
			out = append(out, anchoredChain{trust: c, revocation: c})
			continue
		}
		for _, p := range ext.paths {
			extended := make([]*x509.Certificate, 0, len(c)-1+len(p))
			extended = append(extended, c[:len(c)-1]...)
			out = append(out, anchoredChain{trust: c, revocation: append(extended, p...)})
		}
	}
	return out
}

// anchoredChain is one verified chain to a caller-supplied anchor. trust
// is the verified trust path; revocation extends it with the platform
// issuers above the anchor, whose records still decide revocation. err
// is set when the anchor names a platform issuer that could not be
// authenticated, so its record cannot be consulted.
type anchoredChain struct {
	trust      []*x509.Certificate
	revocation []*x509.Certificate
	err        error
}

// platformPathsAbove returns the platform paths from anchor to the
// platform root, each longer than the anchor alone, used only to find
// the revocation records of the issuers above anchor. An anchor that
// names a platform CA as its issuer is authenticated independently of
// its issuers' current validity: at now, then at the end of the
// validity overlap with the platform issuers. When that cannot finish
// the error says so. Other anchors with no platform path return none.
func platformPathsAbove(ca PlatformCA, anchor *x509.Certificate) ([][]*x509.Certificate, error) {
	var root, inter *x509.Certificate
	if r, err := ca.TrustedRoot(); err == nil {
		root = r
	}
	if i, err := ca.TrustedIntermediate(); err == nil {
		inter = i
	}
	claimsPlatformIssuer := false
	if !bytes.Equal(anchor.RawIssuer, anchor.RawSubject) {
		for _, c := range []*x509.Certificate{root, inter} {
			if c != nil && !c.Equal(anchor) && bytes.Equal(anchor.RawIssuer, c.RawSubject) {
				claimsPlatformIssuer = true
			}
		}
	}
	times := []time.Time{time.Now()}
	if claimsPlatformIssuer {
		for _, certs := range [][]*x509.Certificate{{anchor, inter, root}, {anchor, root}} {
			if at, ok := overlapEnd(certs); ok {
				times = append(times, at)
			}
		}
	}
	roots := x509.NewCertPool()
	if root != nil {
		roots.AddCert(root)
	}
	intermediates := x509.NewCertPool()
	if inter != nil {
		intermediates.AddCert(inter)
	}
	var lastErr error
	for _, at := range times {
		all, err := anchor.Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: intermediates,
			CurrentTime:   at,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		})
		if err != nil {
			lastErr = err
			continue
		}
		var paths [][]*x509.Certificate
		for _, p := range all {
			if len(p) > 1 {
				paths = append(paths, p)
			}
		}
		if len(paths) > 0 {
			return paths, nil
		}
	}
	if claimsPlatformIssuer {
		if lastErr == nil {
			lastErr = errors.New("no platform path above it")
		}
		return nil, fmt.Errorf("platform issuer of anchor %q not authenticated: %w", anchor.Subject.CommonName, lastErr)
	}
	return nil, nil
}

// Verify verifies req.Cert against the platform CA's root and intermediate
// plus req.TrustedRoots. A chain counts only when the leaf's usages are
// permitted by every issuer on it (TCG usages included) and, when
// revocation is requested, when none of its certificates below the anchor
// is revoked by an authoritative source (resolve; nil uses
// PlatformResolver(ca, nil)).
func Verify(ctx context.Context, ca PlatformCA, resolve Resolver, req Request) Result {
	var res Result
	if resolve == nil {
		resolve = PlatformResolver(ca, nil)
	}
	chains, verifyErr := Chains(ca, req.TrustedRoots, req.Cert)
	if verifyErr != nil {
		res.Errors = append(res.Errors, verifyErr.Error())
	}

	if req.VerifyExpiration {
		now := time.Now()
		if now.Before(req.Cert.NotBefore) {
			res.Warnings = append(res.Warnings, "certificate is not yet valid")
		} else if now.After(req.Cert.NotAfter) {
			res.Errors = append(res.Errors, "certificate has expired")
		}
	}

	reported := chains
	if req.VerifyRevocation && verifyErr != nil {
		// The verdict is already invalid, but a revocation the platform
		// recorded still belongs in it. Only the time failed: authenticate
		// the issuer against the platform CA alone, inside the
		// certificate's validity window, and report a revocation found
		// there. A lookup that clears or fails adds nothing.
		if platformChains := timeFailedPlatformChains(ca, req.Cert, verifyErr); len(platformChains) > 0 {
			if revoked, _, _ := chainsRevocation(ctx, platformChains, resolve); revoked {
				res.Revoked = true
				res.Errors = append(res.Errors, "certificate has been revoked")
			}
		}
	}
	if req.VerifyRevocation && verifyErr == nil {
		// A chain ending at a caller-supplied anchor the platform issued
		// (the target itself, or a CA above it such as the platform
		// intermediate) still carries the anchor's issuer verdict: a
		// recorded revocation, or a lookup that fails.
		// The issuers above the anchor are revocation-only links: their
		// usage was never checked against the leaf, so the reported
		// chain is the verified trust path.
		var revocationPaths, trustPaths [][]*x509.Certificate
		var anchorErrs []error
		for _, a := range platformAnchoredChains(ca, chains) {
			if a.err != nil {
				anchorErrs = append(anchorErrs, a.err)
				continue
			}
			revocationPaths = append(revocationPaths, a.revocation)
			trustPaths = append(trustPaths, a.trust)
		}
		revoked, passing, err := chainsRevocation(ctx, revocationPaths, resolve)
		if err != nil && len(anchorErrs) > 0 {
			err = fmt.Errorf("%w: %w", err, errors.Join(anchorErrs...))
		}
		switch {
		case revoked:
			res.Revoked = true
			res.Errors = append(res.Errors, "certificate has been revoked")
		case err != nil:
			res.RevocationErr = err
			res.Errors = append(res.Errors, ErrRevocationUndetermined.Error())
		default:
			reported = [][]*x509.Certificate{trustPaths[passing]}
		}
	}

	if len(reported) > 0 {
		for _, c := range reported[0] {
			res.Chain = append(res.Chain, hex.EncodeToString(c.SerialNumber.Bytes()))
		}
	}
	res.Valid = len(res.Errors) == 0
	return res
}
