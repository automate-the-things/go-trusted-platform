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
	"context"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// zeroTagKeyStore is a MockKeyStore whose next zeroTags generated keys get
// key tag 0, the 1-in-65536 draw that miekg/dns refuses to sign with.
type zeroTagKeyStore struct {
	*MockKeyStore
	zeroTags int
	deletes  int
}

func (z *zeroTagKeyStore) GenerateKSK(ctx context.Context, tenantID, zoneName string, algorithm uint8) (*dns.DNSKEY, error) {
	return z.zeroTag(z.MockKeyStore.GenerateKSK(ctx, tenantID, zoneName, algorithm))
}

func (z *zeroTagKeyStore) GenerateZSK(ctx context.Context, tenantID, zoneName string, algorithm uint8) (*dns.DNSKEY, error) {
	return z.zeroTag(z.MockKeyStore.GenerateZSK(ctx, tenantID, zoneName, algorithm))
}

func (z *zeroTagKeyStore) DeleteKey(ctx context.Context, tenantID, zoneName string, keyType KeyType) error {
	z.deletes++
	return z.MockKeyStore.DeleteKey(ctx, tenantID, zoneName, keyType)
}

// zeroTag rewrites the last two public key bytes of key, in place (the
// mock store holds the same record), so that its key tag is 0.
func (z *zeroTagKeyStore) zeroTag(key *dns.DNSKEY, err error) (*dns.DNSKEY, error) {
	if err != nil || z.zeroTags == 0 {
		return key, err
	}
	z.zeroTags--
	pub, err := base64.StdEncoding.DecodeString(key.PublicKey)
	if err != nil {
		return nil, err
	}
	n := len(pub)
	for w := 0; w < 1<<16; w++ {
		pub[n-2], pub[n-1] = byte(w>>8), byte(w)
		key.PublicKey = base64.StdEncoding.EncodeToString(pub)
		if key.KeyTag() == 0 {
			return key, nil
		}
	}
	return nil, errors.New("no key tag 0 variant of the key")
}

func newZeroTagDNSSECService(t *testing.T, zeroTags int) (*DNSSECService, *zeroTagKeyStore) {
	t.Helper()
	store := &zeroTagKeyStore{MockKeyStore: NewMockKeyStore(), zeroTags: zeroTags}
	return &DNSSECService{
		config:   createTestDNSSECConfig(),
		logger:   createTestLogger(),
		keyStore: store,
	}, store
}

// A key with key tag 0 is replaced: the zone still signs (#3052).
func TestDNSSECService_SignZone_ReplacesKeyWithKeyTagZero(t *testing.T) {
	svc, store := newZeroTagDNSSECService(t, 1)

	zone := createTestZone()
	require.NoError(t, svc.SignZone(zone))

	assert.Equal(t, 1, store.deletes, "the key with tag 0 is deleted")
	assert.NotEmpty(t, zone.RecordSet.RRSIGRecords)
	for _, kt := range []KeyType{KeyTypeKSK, KeyTypeZSK} {
		key, err := store.GetDNSKEY(context.Background(), zone.TenantID, zone.Name, kt)
		require.NoError(t, err)
		assert.NotZero(t, key.KeyTag())
	}
}

// A rollover that draws a key with tag 0 draws again.
func TestDNSSECService_PrepareKeyRollover_ReplacesKeyWithKeyTagZero(t *testing.T) {
	svc, store := newZeroTagDNSSECService(t, 1)

	key, err := svc.PrepareKeyRollover("test-tenant", "example.com", "zsk")
	require.NoError(t, err)
	assert.NotZero(t, key.KeyTag())
	assert.Equal(t, 1, store.deletes)
}

// A store that only ever yields tag 0 keys stops after maxKeyTagAttempts.
func TestDNSSECService_GenerateKeys_EveryKeyTagZero(t *testing.T) {
	svc, store := newZeroTagDNSSECService(t, maxKeyTagAttempts)

	_, _, err := svc.GenerateKeys("test-tenant", "example.com")
	require.ErrorIs(t, err, ErrKeyTagZero)
	assert.Equal(t, maxKeyTagAttempts, store.deletes)
}
