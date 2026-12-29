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

//go:build !fips

// NSEC3 zone signing cannot be exercised in a FIPS build, so its test lives
// here rather than being weakened to run in both.
//
// RFC 5155 registers exactly one NSEC3 hash algorithm — 1, SHA-1 — and
// crypto/sha1 PANICS under GODEBUG=fips140=only. There is no approved variant
// to substitute and none can be added without a new RFC, so this is a property
// of the protocol rather than a gap in this implementation (#249).
//
// The FIPS side is covered in config_fips_test.go, which asserts the
// configuration is refused before anything is signed. The same reasoning puts
// the SHA-1 and MD5 known-answer vectors behind !fips in pkg/bmc.

package dns

import (
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSignZone_NSEC3Mode tests signing with NSEC3
func TestSignZone_NSEC3Mode(t *testing.T) {
	logger := createTestLogger()
	config := &DNSSECConfig{
		Enabled: true,
		DefaultKey: &common.KeyConfig{
			KeyAlgorithm: "ECDSA",
			ECCConfig:    &common.ECCConfig{Curve: "P-256"},
		},
		SignatureExpiry: "30d",
		NSECMode:        "nsec3",
		NSEC3Iterations: 0,
		NSEC3Salt:       "aabb",
	}

	store := NewMockKeyStore()
	service := &DNSSECService{
		config:   config,
		logger:   logger,
		keyStore: store,
	}

	zone := createTestZone()

	err := service.SignZone(zone)
	require.NoError(t, err)

	// Verify NSEC3 records were created
	assert.Greater(t, len(zone.RecordSet.NSEC3Records), 0, "Should have NSEC3 records")

	// Verify NSEC3PARAM record was created
	assert.GreaterOrEqual(t, len(zone.RecordSet.NSEC3PARAMRecords), 1, "Should have NSEC3PARAM record")

	// Should not have NSEC records
	assert.Equal(t, 0, len(zone.RecordSet.NSECRecords), "Should not have NSEC records when using NSEC3")
}

// nsec3Service returns a signing service in NSEC3 mode with salt.
func nsec3Service(salt string) *DNSSECService {
	return &DNSSECService{
		config: &DNSSECConfig{
			Enabled: true,
			DefaultKey: &common.KeyConfig{
				KeyAlgorithm: "ECDSA",
				ECCConfig:    &common.ECCConfig{Curve: "P-256"},
			},
			SignatureExpiry: "30d",
			NSECMode:        "nsec3",
			NSEC3Salt:       salt,
		},
		logger:   createTestLogger(),
		keyStore: NewMockKeyStore(),
	}
}

// TestSignZone_NSEC3RecordsSurviveTheWire: the length fields of an NSEC3
// record count octets (RFC 5155 section 3.2), so a resolver that reads the
// record as it was sent finds the salt, the next hash and the type bitmap.
// Both ways a record is served are checked: the answer and the transfer.
func TestSignZone_NSEC3RecordsSurviveTheWire(t *testing.T) {
	zone := createTestZone()
	require.NoError(t, nsec3Service("aabb").SignZone(zone))

	var served []*dns.NSEC3
	for _, rr := range BuildZoneTransfer(zone) {
		if n, ok := rr.(*dns.NSEC3); ok {
			served = append(served, n)
		}
	}
	require.NotEmpty(t, served, "the transfer carries the NSEC3 chain")
	transferred := len(served)
	for _, r := range zone.RecordSet.NSEC3Records {
		for _, rr := range recordParserFuncs[dns.TypeNSEC3](dns.Fqdn(r.Name), zone) {
			n, ok := rr.(*dns.NSEC3)
			require.True(t, ok)
			served = append(served, n)
		}
	}
	require.Greater(t, len(served), transferred, "an answer carries NSEC3 records")

	for _, n := range served {
		assert.Equal(t, uint8(20), n.HashLength, "a SHA-1 hash has 20 octets")
		assert.Equal(t, uint8(2), n.SaltLength, "the salt aabb has 2 octets")

		wire := make([]byte, dns.MaxMsgSize)
		end, err := dns.PackRR(n, wire, 0, nil, false)
		require.NoError(t, err)
		got, _, err := dns.UnpackRR(wire[:end], 0)
		require.NoError(t, err)
		back, ok := got.(*dns.NSEC3)
		require.True(t, ok)
		assert.Equal(t, n.NextDomain, back.NextDomain)
		assert.Equal(t, n.TypeBitMap, back.TypeBitMap)
	}

	require.NotEmpty(t, zone.RecordSet.NSEC3PARAMRecords)
	for _, rr := range recordParserFuncs[dns.TypeNSEC3PARAM](dns.Fqdn(zone.Name), zone) {
		p, ok := rr.(*dns.NSEC3PARAM)
		require.True(t, ok)
		assert.Equal(t, uint8(2), p.SaltLength, "the salt aabb has 2 octets")
	}
}

// TestSignZone_NSEC3SaltMustBeHexadecimal: a salt that does not decode would
// give every name an empty hash.
func TestSignZone_NSEC3SaltMustBeHexadecimal(t *testing.T) {
	err := nsec3Service("xyz").SignZone(createTestZone())
	var signErr *DNSSECError
	require.ErrorAs(t, err, &signErr)
	assert.ErrorContains(t, err, "nsec3-salt")
}
