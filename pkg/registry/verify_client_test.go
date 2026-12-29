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

package registry

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
)

// testQuoter plays a TPM: it signs TPMS_ATTEST quotes with an ECDSA P-256 AIK.
type testQuoter struct {
	key *ecdsa.PrivateKey
	aik []byte
}

// legacyAIKPrefixLen is the length of the raw key-encoding prefix the old
// allowlist form matched on. Every PKIX key of one type and size shares it,
// which is why the tests show it neither enrolls nor tells keys apart.
const legacyAIKPrefixLen = 16

func newTestQuoter(t *testing.T) *testQuoter {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate AIK: %v", err)
	}
	aik, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("marshal AIK: %v", err)
	}
	return &testQuoter{key: key, aik: aik}
}

// testQuote marshals a TPMS_ATTEST quote over nonce and the SHA-256 PCR values.
func testQuote(nonce []byte, pcrValues map[int][]byte) []byte {
	indices := make([]int, 0, len(pcrValues))
	for idx := range pcrValues {
		indices = append(indices, idx)
	}
	sort.Ints(indices)
	hasher := sha256.New()
	pcrs := make([]uint, 0, len(indices))
	for _, idx := range indices {
		hasher.Write(pcrValues[idx])
		pcrs = append(pcrs, uint(idx))
	}
	attest := tpm2.TPMSAttest{
		Magic:           tpm2.TPMGeneratedValue,
		Type:            tpm2.TPMSTAttestQuote,
		QualifiedSigner: tpm2.TPM2BName{Buffer: []byte("test-ak")},
		ExtraData:       tpm2.TPM2BData{Buffer: nonce},
		Attested: tpm2.NewTPMUAttest(tpm2.TPMSTAttestQuote, &tpm2.TPMSQuoteInfo{
			PCRSelect: tpm2.TPMLPCRSelection{
				PCRSelections: []tpm2.TPMSPCRSelection{{
					Hash:      tpm2.TPMAlgSHA256,
					PCRSelect: tpm2.PCClientCompatible.PCRs(pcrs...),
				}},
			},
			PCRDigest: tpm2.TPM2BDigest{Buffer: hasher.Sum(nil)},
		}),
	}
	return tpm2.Marshal(attest)
}

func (q *testQuoter) sign(t *testing.T, quote []byte) []byte {
	t.Helper()
	digest := sha256.Sum256(quote)
	sig, err := ecdsa.SignASN1(rand.Reader, q.key, digest[:])
	if err != nil {
		t.Fatalf("sign quote: %v", err)
	}
	return sig
}

// enroll lists q's AIK in reg's allowed_aiks, as an operator enrolls a TPM.
func (q *testQuoter) enroll(t *testing.T, reg *Registry) {
	t.Helper()
	fingerprint, err := aikFingerprint(q.aik)
	if err != nil {
		t.Fatalf("aikFingerprint: %v", err)
	}
	reg.config.Attestation.AllowedAIKs = append(reg.config.Attestation.AllowedAIKs, fingerprint)
}

// evidence answers a nonce reg issued with a signed quote over pcrs, from a
// quoter whose AIK reg has enrolled.
func (q *testQuoter) evidence(t *testing.T, reg *Registry, clientID string, pcrs map[int][]byte) *AttestationEvidence {
	t.Helper()
	if !reg.aikEnrolled(mustAIKFingerprint(t, q.aik)) {
		q.enroll(t, reg)
	}
	nonce, err := reg.IssueNonce(context.Background())
	if err != nil {
		t.Fatalf("IssueNonce: %v", err)
	}
	quote := testQuote(nonce, pcrs)
	return &AttestationEvidence{
		Quote:              quote,
		Signature:          q.sign(t, quote),
		SignatureAlgorithm: x509.ECDSAWithSHA256.String(),
		AIK:                q.aik,
		ClientID:           clientID,
		PCRs:               pcrs,
		Nonce:              nonce,
		Timestamp:          reg.now(),
	}
}

var (
	testPCR7  = sha256.Sum256([]byte("secure-boot"))
	otherPCR7 = sha256.Sum256([]byte("tampered"))
)

func attestingRegistry(t *testing.T, requiredPCRs map[int][]byte) *Registry {
	t.Helper()
	cfg := validTestConfig()
	cfg.Attestation.RequireAttestation = true
	cfg.Attestation.RequiredPCRs = requiredPCRs
	cfg.Attestation.QuoteMaxAge = 10 * time.Minute
	cfg.Attestation.NonceValidityDuration = time.Minute
	cfg.Attestation.CacheSessionDuration = time.Hour
	reg, err := NewRegistry(cfg, testLogger())
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	t.Cleanup(func() { _ = reg.Close() })
	return reg
}

func TestVerifyClientAcceptsASignedFreshQuote(t *testing.T) {
	reg := attestingRegistry(t, map[int][]byte{7: testPCR7[:]})
	q := newTestQuoter(t)
	if err := reg.VerifyClient(context.Background(), q.evidence(t, reg, "client-1", map[int][]byte{7: testPCR7[:]})); err != nil {
		t.Fatalf("VerifyClient: %v", err)
	}
	if _, ok := reg.GetSession("client-1"); !ok {
		t.Fatal("verified client has no session")
	}
}

func TestVerifyClientAttestationNotRequired(t *testing.T) {
	cfg := validTestConfig()
	cfg.Attestation.RequireAttestation = false
	reg, err := NewRegistry(cfg, testLogger())
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	defer func() { _ = reg.Close() }()
	if err := reg.VerifyClient(context.Background(), nil); err != nil {
		t.Fatalf("VerifyClient with attestation off: %v", err)
	}
}

func TestVerifyClientRefusesNilEvidence(t *testing.T) {
	reg := attestingRegistry(t, nil)
	var target ErrAttestationRequired
	if err := reg.VerifyClient(context.Background(), nil); !errors.As(err, &target) {
		t.Fatalf("VerifyClient(nil) = %v, want ErrAttestationRequired", err)
	}
}

// TestVerifyClientRefusals drives every check VerifyClient makes: each case
// spoils one property of otherwise valid evidence and must be refused with no
// session created.
func TestVerifyClientRefusals(t *testing.T) {
	pcrs := map[int][]byte{7: testPCR7[:]}
	tests := []struct {
		name     string
		required map[int][]byte
		spoil    func(t *testing.T, reg *Registry, q *testQuoter, ev *AttestationEvidence)
		wantPCR  bool
	}{
		{name: "no client id", spoil: func(_ *testing.T, _ *Registry, _ *testQuoter, ev *AttestationEvidence) {
			ev.ClientID = ""
		}},
		{name: "signature tampered", spoil: func(_ *testing.T, _ *Registry, _ *testQuoter, ev *AttestationEvidence) {
			ev.Signature[len(ev.Signature)-1] ^= 0xff
		}},
		{name: "no signature", spoil: func(_ *testing.T, _ *Registry, _ *testQuoter, ev *AttestationEvidence) {
			ev.Signature = nil
		}},
		{name: "no signature algorithm", spoil: func(_ *testing.T, _ *Registry, _ *testQuoter, ev *AttestationEvidence) {
			ev.SignatureAlgorithm = ""
		}},
		{name: "signed by another AIK", spoil: func(t *testing.T, reg *Registry, _ *testQuoter, ev *AttestationEvidence) {
			other := newTestQuoter(t)
			other.enroll(t, reg)
			ev.AIK = other.aik
		}},
		{name: "AIK not a public key", spoil: func(_ *testing.T, _ *Registry, _ *testQuoter, ev *AttestationEvidence) {
			ev.AIK = []byte("not a key")
		}},
		{name: "nonce not issued", spoil: func(t *testing.T, _ *Registry, q *testQuoter, ev *AttestationEvidence) {
			ev.Nonce = []byte("not-issued-by-this-registry-0000")
			ev.Quote = testQuote(ev.Nonce, ev.PCRs)
			ev.Signature = q.sign(t, ev.Quote)
		}},
		{name: "no nonce", spoil: func(_ *testing.T, _ *Registry, _ *testQuoter, ev *AttestationEvidence) {
			ev.Nonce = nil
		}},
		{name: "nonce expired", spoil: func(_ *testing.T, reg *Registry, _ *testQuoter, _ *AttestationEvidence) {
			later := reg.now().Add(2 * time.Minute)
			reg.now = func() time.Time { return later }
		}},
		{name: "quote over another nonce", spoil: func(t *testing.T, reg *Registry, q *testQuoter, ev *AttestationEvidence) {
			other, err := reg.IssueNonce(context.Background())
			if err != nil {
				t.Fatalf("IssueNonce: %v", err)
			}
			ev.Quote = testQuote(other, ev.PCRs)
			ev.Signature = q.sign(t, ev.Quote)
		}},
		{name: "reported PCRs differ from the quoted ones", spoil: func(_ *testing.T, _ *Registry, _ *testQuoter, ev *AttestationEvidence) {
			ev.PCRs = map[int][]byte{7: otherPCR7[:]}
		}},
		{name: "no PCRs", spoil: func(_ *testing.T, _ *Registry, _ *testQuoter, ev *AttestationEvidence) {
			ev.PCRs = nil
		}},
		{name: "required PCR differs", required: map[int][]byte{7: otherPCR7[:]}, wantPCR: true},
		{name: "required PCR not quoted", required: map[int][]byte{0: testPCR7[:]}, wantPCR: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reg := attestingRegistry(t, tt.required)
			q := newTestQuoter(t)
			ev := q.evidence(t, reg, "client-1", pcrs)
			if tt.spoil != nil {
				tt.spoil(t, reg, q, ev)
			}
			err := reg.VerifyClient(context.Background(), ev)
			if tt.wantPCR {
				var target ErrPCRMismatch
				if !errors.As(err, &target) {
					t.Fatalf("VerifyClient = %v, want ErrPCRMismatch", err)
				}
			} else {
				var target ErrInvalidQuote
				if !errors.As(err, &target) {
					t.Fatalf("VerifyClient = %v, want ErrInvalidQuote", err)
				}
			}
			if _, ok := reg.GetSession("client-1"); ok {
				t.Fatal("refused client got a session")
			}
		})
	}
}

func TestVerifyClientRefusesAReplayedQuote(t *testing.T) {
	reg := attestingRegistry(t, nil)
	q := newTestQuoter(t)
	ev := q.evidence(t, reg, "client-1", map[int][]byte{7: testPCR7[:]})
	if err := reg.VerifyClient(context.Background(), ev); err != nil {
		t.Fatalf("first VerifyClient: %v", err)
	}
	reg.InvalidateSession("client-1")
	var target ErrInvalidQuote
	if err := reg.VerifyClient(context.Background(), ev); !errors.As(err, &target) {
		t.Fatalf("replayed VerifyClient = %v, want ErrInvalidQuote", err)
	}
}

// TestVerifyClientRejectedQuoteKeepsTheChallenge: evidence naming a nonce its
// quote does not sign is refused without consuming that nonce, so the
// legitimate answer to the challenge still verifies (#3233).
func TestVerifyClientRejectedQuoteKeepsTheChallenge(t *testing.T) {
	reg := attestingRegistry(t, nil)
	q := newTestQuoter(t)
	pcrs := map[int][]byte{7: testPCR7[:]}
	legit := q.evidence(t, reg, "client-1", pcrs)

	other, err := reg.IssueNonce(context.Background())
	if err != nil {
		t.Fatalf("IssueNonce: %v", err)
	}
	forged := *legit
	forged.Quote = testQuote(other, pcrs)
	forged.Signature = q.sign(t, forged.Quote)
	var target ErrInvalidQuote
	if err := reg.VerifyClient(context.Background(), &forged); !errors.As(err, &target) {
		t.Fatalf("mismatched-nonce VerifyClient = %v, want ErrInvalidQuote", err)
	}
	if err := reg.VerifyClient(context.Background(), legit); err != nil {
		t.Fatalf("legitimate VerifyClient after a rejected quote: %v", err)
	}
}

// TestVerifyClientFailedCheckKeepsTheChallenge: a quote refused on its PCRs
// leaves the challenge outstanding; the nonce is consumed only on success.
func TestVerifyClientFailedCheckKeepsTheChallenge(t *testing.T) {
	reg := attestingRegistry(t, nil)
	q := newTestQuoter(t)
	ev := q.evidence(t, reg, "client-1", map[int][]byte{7: testPCR7[:]})
	ev.PCRs = map[int][]byte{7: otherPCR7[:]}
	var target ErrInvalidQuote
	if err := reg.VerifyClient(context.Background(), ev); !errors.As(err, &target) {
		t.Fatalf("VerifyClient = %v, want ErrInvalidQuote", err)
	}
	reg.nonceMu.Lock()
	_, outstanding := reg.nonces[string(ev.Nonce)]
	reg.nonceMu.Unlock()
	if !outstanding {
		t.Fatal("a refused quote consumed its challenge")
	}
}

// TestVerifyClientPCRPolicyMismatchKeepsTheChallenge: a quote whose signed
// digest is valid but whose PCRs miss the required_pcrs policy is refused
// with ErrPCRMismatch and leaves its challenge outstanding, so the nonce is
// consumed only after the policy check (#3248).
func TestVerifyClientPCRPolicyMismatchKeepsTheChallenge(t *testing.T) {
	reg := attestingRegistry(t, map[int][]byte{7: testPCR7[:]})
	q := newTestQuoter(t)
	ev := q.evidence(t, reg, "client-1", map[int][]byte{7: otherPCR7[:]})
	var target ErrPCRMismatch
	if err := reg.VerifyClient(context.Background(), ev); !errors.As(err, &target) {
		t.Fatalf("VerifyClient = %v, want ErrPCRMismatch", err)
	}
	if target.PCRIndex != 7 {
		t.Errorf("ErrPCRMismatch.PCRIndex = %d, want 7", target.PCRIndex)
	}
	reg.nonceMu.Lock()
	_, outstanding := reg.nonces[string(ev.Nonce)]
	reg.nonceMu.Unlock()
	if !outstanding {
		t.Fatal("a quote the PCR policy refused consumed its challenge")
	}
	if _, ok := reg.GetSession("client-1"); ok {
		t.Fatal("refused client got a session")
	}
}

// TestVerifyClientRefusesShiftedPCRBoundaries: two PCRs whose reported
// values concatenate to the quoted bytes but split them at another boundary
// hash to the signed digest; the fixed SHA-256 width refuses them (#3233).
func TestVerifyClientRefusesShiftedPCRBoundaries(t *testing.T) {
	pcr0 := sha256.Sum256([]byte("firmware"))
	quoted := map[int][]byte{0: pcr0[:], 7: testPCR7[:]}
	concat := append(append([]byte{}, pcr0[:]...), testPCR7[:]...)
	tests := []struct {
		name     string
		reported map[int][]byte
	}{
		{name: "first PCR long", reported: map[int][]byte{0: concat[:33], 7: concat[33:]}},
		{name: "first PCR short", reported: map[int][]byte{0: concat[:31], 7: concat[31:]}},
		{name: "first PCR empty", reported: map[int][]byte{0: {}, 7: concat}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reg := attestingRegistry(t, map[int][]byte{7: concat[33:]})
			q := newTestQuoter(t)
			ev := q.evidence(t, reg, "client-1", quoted)
			ev.PCRs = tt.reported
			var target ErrInvalidQuote
			if err := reg.VerifyClient(context.Background(), ev); !errors.As(err, &target) {
				t.Fatalf("VerifyClient = %v, want ErrInvalidQuote", err)
			}
			if _, ok := reg.GetSession("client-1"); ok {
				t.Fatal("refused client got a session")
			}
		})
	}
}

// TestVerifyClientQuoteMaxAgeCapsTheChallenge: with nonce_validity_duration
// above quote_max_age, a quote answered past quote_max_age is refused even
// though the nonce alone would still be valid and the unsigned evidence
// timestamp claims it is new (#3233).
func TestVerifyClientQuoteMaxAgeCapsTheChallenge(t *testing.T) {
	reg := attestingRegistry(t, nil)
	reg.config.Attestation.NonceValidityDuration = 10 * time.Minute
	reg.config.Attestation.QuoteMaxAge = time.Minute
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	current := start
	reg.now = func() time.Time { return current }
	q := newTestQuoter(t)
	pcrs := map[int][]byte{7: testPCR7[:]}

	ev := q.evidence(t, reg, "client-1", pcrs)
	current = start.Add(2 * time.Minute)
	ev.Timestamp = current
	var target ErrInvalidQuote
	if err := reg.VerifyClient(context.Background(), ev); !errors.As(err, &target) {
		t.Fatalf("VerifyClient past quote_max_age = %v, want ErrInvalidQuote", err)
	}

	ev = q.evidence(t, reg, "client-1", pcrs)
	current = current.Add(time.Minute)
	if err := reg.VerifyClient(context.Background(), ev); err != nil {
		t.Fatalf("VerifyClient at exactly quote_max_age: %v", err)
	}
}

func mustAIKFingerprint(t *testing.T, aik []byte) string {
	t.Helper()
	fingerprint, err := aikFingerprint(aik)
	if err != nil {
		t.Fatalf("aikFingerprint: %v", err)
	}
	return fingerprint
}

// TestVerifyClientRequiresAnEnrolledAIK: a quote correctly signed by a key
// the evidence carries is refused unless that key is enrolled, including
// with an empty allowlist and with an enrolled key of the same encoding
// prefix (#3233).
func TestVerifyClientRequiresAnEnrolledAIK(t *testing.T) {
	pcrs := map[int][]byte{7: testPCR7[:]}
	tests := []struct {
		name   string
		enroll func(t *testing.T, reg *Registry, q *testQuoter)
	}{
		{name: "empty allowlist", enroll: func(_ *testing.T, reg *Registry, _ *testQuoter) {
			reg.config.Attestation.AllowedAIKs = nil
		}},
		{name: "another key enrolled", enroll: func(t *testing.T, reg *Registry, _ *testQuoter) {
			reg.config.Attestation.AllowedAIKs = []string{mustAIKFingerprint(t, newTestQuoter(t).aik)}
		}},
		{name: "old 16-byte prefix fingerprint enrolled", enroll: func(_ *testing.T, reg *Registry, q *testQuoter) {
			// Every P-256 PKIX key shares its first 16 bytes; the old
			// prefix fingerprint named them all.
			reg.config.Attestation.AllowedAIKs = []string{hex.EncodeToString(q.aik[:legacyAIKPrefixLen])}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reg := attestingRegistry(t, nil)
			q := newTestQuoter(t)
			ev := q.evidence(t, reg, "client-1", pcrs)
			tt.enroll(t, reg, q)
			var target ErrAIKNotAllowed
			if err := reg.VerifyClient(context.Background(), ev); !errors.As(err, &target) {
				t.Fatalf("VerifyClient = %v, want ErrAIKNotAllowed", err)
			}
			if _, ok := reg.GetSession("client-1"); ok {
				t.Fatal("refused client got a session")
			}
		})
	}
}

// TestNewRegistryRefusesLegacyAllowedAIKs: an allowed_aiks entry VerifyClient
// can never match (the old 32-character prefix, a non-hex string) fails
// construction with an error naming allowed_aiks and the re-enrollment,
// rather than a registry that refuses every client; a fingerprint loads,
// upper-cased and padded, and verifies its client (#3248).
func TestNewRegistryRefusesLegacyAllowedAIKs(t *testing.T) {
	q := newTestQuoter(t)
	for name, entry := range map[string]string{
		"old 16-byte prefix": hex.EncodeToString(q.aik[:legacyAIKPrefixLen]),
		"not hex":            strings.Repeat("z", 64),
		"empty":              "",
	} {
		t.Run(name, func(t *testing.T) {
			cfg := validTestConfig()
			cfg.Attestation.RequireAttestation = true
			cfg.Attestation.AllowedAIKs = []string{mustAIKFingerprint(t, q.aik), entry}
			_, err := NewRegistry(cfg, testLogger())
			var invalid ErrInvalidConfig
			if !errors.As(err, &invalid) {
				t.Fatalf("NewRegistry = %v, want ErrInvalidConfig", err)
			}
			if invalid.Field != "attestation.allowed_aiks" || !strings.Contains(invalid.Reason, "re-enroll") {
				t.Fatalf("error %v does not name allowed_aiks and the re-enrollment", err)
			}
		})
	}

	cfg := validTestConfig()
	cfg.Attestation.RequireAttestation = true
	cfg.Attestation.AllowedAIKs = []string{" " + strings.ToUpper(mustAIKFingerprint(t, q.aik)) + " "}
	reg, err := NewRegistry(cfg, testLogger())
	if err != nil {
		t.Fatalf("NewRegistry with an enrolled fingerprint: %v", err)
	}
	defer func() { _ = reg.Close() }()
	// The upper-cased, padded entry that loaded also matches: VerifyClient
	// accepts the enrolled AIK's quote.
	if err := reg.VerifyClient(context.Background(), q.evidence(t, reg, "client-1", map[int][]byte{7: testPCR7[:]})); err != nil {
		t.Fatalf("VerifyClient under the upper-cased, padded enrollment: %v", err)
	}
}

// TestAIKFingerprintIsCanonical: DER and PEM encodings of one key share a
// fingerprint, the full SHA-256 of the PKIX encoding; keys with a common
// encoding prefix do not; garbage is refused.
func TestAIKFingerprintIsCanonical(t *testing.T) {
	a, b := newTestQuoter(t), newTestQuoter(t)
	der := mustAIKFingerprint(t, a.aik)
	pemFP := mustAIKFingerprint(t, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: a.aik}))
	sum := sha256.Sum256(a.aik)
	if der != pemFP || der != hex.EncodeToString(sum[:]) {
		t.Fatalf("fingerprints differ: der %s pem %s", der, pemFP)
	}
	if string(a.aik[:legacyAIKPrefixLen]) != string(b.aik[:legacyAIKPrefixLen]) {
		t.Fatal("test keys do not share an encoding prefix")
	}
	if der == mustAIKFingerprint(t, b.aik) {
		t.Fatal("distinct keys share a fingerprint")
	}
	if _, err := aikFingerprint([]byte("not a key")); err == nil {
		t.Fatal("aikFingerprint accepted garbage")
	}
	if _, err := aikFingerprint(nil); err == nil {
		t.Fatal("aikFingerprint accepted an empty AIK")
	}
}

// TestVerifyClientAcceptsAnEnrolledAIKInAnyCase: enrollment entries match
// case-insensitively.
func TestVerifyClientAcceptsAnEnrolledAIKInAnyCase(t *testing.T) {
	reg := attestingRegistry(t, nil)
	q := newTestQuoter(t)
	reg.config.Attestation.AllowedAIKs = []string{strings.ToUpper(mustAIKFingerprint(t, q.aik))}
	if err := reg.VerifyClient(context.Background(), q.evidence(t, reg, "client-1", map[int][]byte{7: testPCR7[:]})); err != nil {
		t.Fatalf("VerifyClient: %v", err)
	}
	if len(reg.config.Attestation.AllowedAIKs) != 1 {
		t.Fatal("evidence re-enrolled an already enrolled AIK")
	}
}

func TestIssueNonceIsRandomAndRefusedAfterClose(t *testing.T) {
	reg := attestingRegistry(t, nil)
	a, err := reg.IssueNonce(context.Background())
	if err != nil {
		t.Fatalf("IssueNonce: %v", err)
	}
	b, err := reg.IssueNonce(context.Background())
	if err != nil {
		t.Fatalf("IssueNonce: %v", err)
	}
	if len(a) != nonceLength || string(a) == string(b) {
		t.Fatalf("nonces not fresh: %x %x", a, b)
	}
	_ = reg.Close()
	if _, err := reg.IssueNonce(context.Background()); err == nil {
		t.Fatal("IssueNonce after Close succeeded")
	}
}
