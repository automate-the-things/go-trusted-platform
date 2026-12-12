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

// zeroTagKeyStore hands out keys whose DNSKEY key tag is 0 for the first
// zeroDraws generations of each key type, then real keys: the case a random
// key hits about once in 65536 draws (#3052, "dns: bad key" with
// zsk_keytag 0).
type zeroTagKeyStore struct {
	*MockKeyStore
	zeroDraws int
	draws     map[KeyType]int
	deletes   map[KeyType]int
}

func newZeroTagKeyStore(zeroDraws int) *zeroTagKeyStore {
	return &zeroTagKeyStore{
		MockKeyStore: NewMockKeyStore(),
		zeroDraws:    zeroDraws,
		draws:        map[KeyType]int{},
		deletes:      map[KeyType]int{},
	}
}

func (z *zeroTagKeyStore) GenerateKSK(ctx context.Context, tenantID, zoneName string, algorithm uint8) (*dns.DNSKEY, error) {
	return z.generate(ctx, tenantID, zoneName, KeyTypeKSK, algorithm, 257)
}

func (z *zeroTagKeyStore) GenerateZSK(ctx context.Context, tenantID, zoneName string, algorithm uint8) (*dns.DNSKEY, error) {
	return z.generate(ctx, tenantID, zoneName, KeyTypeZSK, algorithm, 256)
}

func (z *zeroTagKeyStore) generate(ctx context.Context, tenantID, zoneName string, kt KeyType, algorithm uint8, flags uint16) (*dns.DNSKEY, error) {
	key, err := z.MockKeyStore.generateKey(ctx, tenantID, zoneName, kt, algorithm, flags)
	if err != nil {
		return nil, err
	}
	z.draws[kt]++
	if z.draws[kt] <= z.zeroDraws {
		zeroKeyTag(key)
	}
	return key, nil
}

func (z *zeroTagKeyStore) DeleteKey(ctx context.Context, tenantID, zoneName string, kt KeyType) error {
	z.deletes[kt]++
	return z.MockKeyStore.DeleteKey(ctx, tenantID, zoneName, kt)
}

// zeroKeyTag rewrites the last two bytes of the key's public key so that its
// key tag is 0. The key tag is a folded 16-bit sum of the record's wire form,
// so some value of one 16-bit word makes it 0.
func zeroKeyTag(key *dns.DNSKEY) {
	pub, err := base64.StdEncoding.DecodeString(key.PublicKey)
	if err != nil || len(pub) < 2 {
		panic("zeroKeyTag: unusable public key")
	}
	for w := 0; w <= 0xFFFF; w++ {
		pub[len(pub)-2] = byte(w >> 8)
		pub[len(pub)-1] = byte(w)
		key.PublicKey = base64.StdEncoding.EncodeToString(pub)
		if key.KeyTag() == 0 {
			return
		}
	}
	panic("zeroKeyTag: no public key with key tag 0")
}

func TestZeroKeyTag_MakesTheTagZero(t *testing.T) {
	store := NewMockKeyStore()
	key, err := store.GenerateZSK(context.Background(), "t", "example.com.", dns.ECDSAP256SHA256)
	require.NoError(t, err)
	zeroKeyTag(key)
	assert.Equal(t, uint16(0), key.KeyTag())
}

func TestGenerateKeys_DrawsAgainOnKeyTagZero(t *testing.T) {
	svc, _ := createTestDNSSECServiceWithMock(t)
	store := newZeroTagKeyStore(2)
	svc.keyStore = store

	ksk, zsk, err := svc.GenerateKeys("test-tenant", "example.com.")
	require.NoError(t, err)
	assert.NotZero(t, ksk.KeyTag(), "the KSK handed out must have a usable key tag")
	assert.NotZero(t, zsk.KeyTag(), "the ZSK handed out must have a usable key tag")
	assert.Equal(t, 3, store.draws[KeyTypeZSK], "two ZSKs with key tag 0 are discarded")
	assert.Equal(t, 2, store.deletes[KeyTypeZSK], "each discarded ZSK is deleted")
	assert.Equal(t, 3, store.draws[KeyTypeKSK])
	assert.Equal(t, 2, store.deletes[KeyTypeKSK])

	stored, err := store.GetDNSKEY(context.Background(), "test-tenant", "example.com.", KeyTypeZSK)
	require.NoError(t, err)
	assert.Equal(t, zsk.KeyTag(), stored.KeyTag(), "the store keeps the key handed out")
}

func TestSignZone_KeyTagZeroDrawIsNotABadKey(t *testing.T) {
	svc, _ := createTestDNSSECServiceWithMock(t)
	svc.keyStore = newZeroTagKeyStore(1)

	err := svc.SignZone(createTestZone())
	require.NoError(t, err, "a key drawn with tag 0 must not fail signing with dns: bad key")
}

func TestGenerateKeys_KeyTagZeroEveryDrawFails(t *testing.T) {
	svc, _ := createTestDNSSECServiceWithMock(t)
	svc.keyStore = newZeroTagKeyStore(maxKeyTagAttempts)

	_, _, err := svc.GenerateKeys("test-tenant", "example.com.")
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrKeyTagZero), "got %v", err)
}

func TestPrepareKeyRollover_DrawsAgainOnKeyTagZero(t *testing.T) {
	svc, _ := createTestDNSSECServiceWithMock(t)
	_, _, err := svc.GenerateKeys("test-tenant", "example.com.")
	require.NoError(t, err)
	store := newZeroTagKeyStore(1)
	store.MockKeyStore = svc.keyStore.(*MockKeyStore)
	svc.keyStore = store

	key, err := svc.PrepareKeyRollover("test-tenant", "example.com.", "zsk")
	require.NoError(t, err)
	assert.NotZero(t, key.KeyTag())
	assert.Equal(t, 2, store.draws[KeyTypeZSK])
}
