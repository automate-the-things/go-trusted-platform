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

package dns

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// keyTagZeroKeyStore returns a DNSKEY whose key tag is 0 for the first
// zeroTags generations of each key type, then the MockKeyStore's keys.
type keyTagZeroKeyStore struct {
	*MockKeyStore
	zeroTags  int
	generated map[KeyType]int
	deleted   map[KeyType]int
}

func newKeyTagZeroKeyStore(zeroTags int) *keyTagZeroKeyStore {
	return &keyTagZeroKeyStore{
		MockKeyStore: NewMockKeyStore(),
		zeroTags:     zeroTags,
		generated:    map[KeyType]int{},
		deleted:      map[KeyType]int{},
	}
}

// keyTagZeroDNSKEY returns a DNSKEY with the given flags and algorithm whose
// RFC 4034 key tag is 0, found by searching the public key bytes, or nil.
func keyTagZeroDNSKEY(zoneName string, flags uint16, algorithm uint8) *dns.DNSKEY {
	pub := bytes.Repeat([]byte{0xff}, 64)
	key := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: dns.Fqdn(zoneName), Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 86400},
		Flags:     flags,
		Protocol:  3,
		Algorithm: algorithm,
	}
	// The key tag is a ones' complement style sum of the RDATA's 16-bit
	// words, so sweeping the last word reaches every tag, 0 included.
	for i := 0; i < 1<<16; i++ {
		pub[62], pub[63] = byte(i>>8), byte(i)
		key.PublicKey = base64.StdEncoding.EncodeToString(pub)
		if key.KeyTag() == 0 {
			return key
		}
	}
	return nil
}

func (k *keyTagZeroKeyStore) generate(t KeyType, flags uint16, zoneName string, algorithm uint8, real func() (*dns.DNSKEY, error)) (*dns.DNSKEY, error) {
	k.generated[t]++
	key, err := real()
	if err != nil || k.generated[t] > k.zeroTags {
		return key, err
	}
	return keyTagZeroDNSKEY(zoneName, flags, algorithm), nil
}

func (k *keyTagZeroKeyStore) GenerateKSK(ctx context.Context, tenantID, zoneName string, algorithm uint8) (*dns.DNSKEY, error) {
	return k.generate(KeyTypeKSK, 257, zoneName, algorithm, func() (*dns.DNSKEY, error) {
		return k.MockKeyStore.GenerateKSK(ctx, tenantID, zoneName, algorithm)
	})
}

func (k *keyTagZeroKeyStore) GenerateZSK(ctx context.Context, tenantID, zoneName string, algorithm uint8) (*dns.DNSKEY, error) {
	return k.generate(KeyTypeZSK, 256, zoneName, algorithm, func() (*dns.DNSKEY, error) {
		return k.MockKeyStore.GenerateZSK(ctx, tenantID, zoneName, algorithm)
	})
}

func (k *keyTagZeroKeyStore) DeleteKey(ctx context.Context, tenantID, zoneName string, keyType KeyType) error {
	k.deleted[keyType]++
	return k.MockKeyStore.DeleteKey(ctx, tenantID, zoneName, keyType)
}

func newKeyTagZeroService(t *testing.T, zeroTags int) (*DNSSECService, *keyTagZeroKeyStore) {
	t.Helper()
	svc, _ := createTestDNSSECServiceWithMock(t)
	store := newKeyTagZeroKeyStore(zeroTags)
	svc.keyStore = store
	return svc, store
}

func TestKeyTagZeroDNSKEY_HasKeyTagZero(t *testing.T) {
	key := keyTagZeroDNSKEY("example.com.", 256, dns.ECDSAP256SHA256)
	require.NotNil(t, key)
	assert.Zero(t, key.KeyTag())
}

// A key whose key tag is 0 cannot sign ("dns: bad key"), so GenerateKeys
// discards it and generates another; the zone then signs.
func TestGenerateKeys_RegeneratesKeyWithKeyTagZero(t *testing.T) {
	svc, store := newKeyTagZeroService(t, 1)

	ksk, zsk, err := svc.GenerateKeys("test-tenant", "example.com.")
	require.NoError(t, err)
	assert.NotZero(t, ksk.KeyTag())
	assert.NotZero(t, zsk.KeyTag())
	assert.Equal(t, 2, store.generated[KeyTypeKSK])
	assert.Equal(t, 2, store.generated[KeyTypeZSK])
	assert.Equal(t, 1, store.deleted[KeyTypeKSK])
	assert.Equal(t, 1, store.deleted[KeyTypeZSK])

	signer, err := store.GetSigner(context.Background(), "test-tenant", "example.com.", KeyTypeZSK)
	require.NoError(t, err)
	rrsig := &dns.RRSIG{
		Hdr:        dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 3600},
		Algorithm:  zsk.Algorithm,
		KeyTag:     zsk.KeyTag(),
		SignerName: "example.com.",
		Inception:  1,
		Expiration: 1 << 31,
	}
	a, err := dns.NewRR("example.com. 3600 IN A 192.0.2.1")
	require.NoError(t, err)
	require.NoError(t, rrsig.Sign(signer, []dns.RR{a}))
}

func TestGenerateKeys_KeyTagZeroEveryAttempt(t *testing.T) {
	svc, store := newKeyTagZeroService(t, maxKeyTagAttempts)

	_, _, err := svc.GenerateKeys("test-tenant", "example.com.")
	require.ErrorIs(t, err, ErrKeyTagZero)
	assert.Equal(t, maxKeyTagAttempts, store.generated[KeyTypeKSK])
	assert.Equal(t, maxKeyTagAttempts, store.deleted[KeyTypeKSK])
}

func TestPrepareKeyRollover_RegeneratesKeyWithKeyTagZero(t *testing.T) {
	svc, store := newKeyTagZeroService(t, 0)
	_, _, err := svc.GenerateKeys("test-tenant", "example.com.")
	require.NoError(t, err)

	store.zeroTags = store.generated[KeyTypeZSK] + 1
	key, err := svc.PrepareKeyRollover("test-tenant", "example.com.", "zsk")
	require.NoError(t, err)
	assert.NotZero(t, key.KeyTag())
}
