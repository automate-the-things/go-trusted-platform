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
	"encoding/binary"
	"errors"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// zeroKeyTagPublicKey returns a base64 64-byte public key whose DNSKEY key
// tag, with the given flags and algorithm, is 0.
func zeroKeyTagPublicKey(t *testing.T, flags uint16, algorithm uint8) string {
	t.Helper()
	// The key tag adds the key's 16-bit words and folds the carry back in
	// once: it is 0 only when that sum wraps to exactly 65536, so the fixed
	// bytes are 0xFF to make the sum large enough to wrap.
	raw := make([]byte, 64)
	for i := range raw {
		raw[i] = 0xFF
	}
	for i := uint32(0); i < 1<<24; i++ {
		binary.BigEndian.PutUint32(raw[:4], i)
		key := &dns.DNSKEY{Flags: flags, Protocol: 3, Algorithm: algorithm, PublicKey: base64.StdEncoding.EncodeToString(raw)}
		if key.KeyTag() == 0 {
			return key.PublicKey
		}
	}
	t.Fatal("no public key with key tag 0 found")
	return ""
}

// zeroTagKeyStore hands back a DNSKEY with key tag 0 for the first
// zeroTags generations, as a random key does about once in 65536.
type zeroTagKeyStore struct {
	*MockKeyStore
	t         *testing.T
	zeroTags  int
	deleteErr error
	generated int
	deleted   int
}

func (z *zeroTagKeyStore) maybeZero(key *dns.DNSKEY, err error) (*dns.DNSKEY, error) {
	z.generated++
	if err != nil || z.zeroTags == 0 {
		return key, err
	}
	z.zeroTags--
	zero := *key
	zero.PublicKey = zeroKeyTagPublicKey(z.t, key.Flags, key.Algorithm)
	return &zero, nil
}

func (z *zeroTagKeyStore) GenerateKSK(ctx context.Context, tenantID, zoneName string, algorithm uint8) (*dns.DNSKEY, error) {
	return z.maybeZero(z.MockKeyStore.GenerateKSK(ctx, tenantID, zoneName, algorithm))
}

func (z *zeroTagKeyStore) GenerateZSK(ctx context.Context, tenantID, zoneName string, algorithm uint8) (*dns.DNSKEY, error) {
	return z.maybeZero(z.MockKeyStore.GenerateZSK(ctx, tenantID, zoneName, algorithm))
}

func (z *zeroTagKeyStore) DeleteKey(ctx context.Context, tenantID, zoneName string, keyType KeyType) error {
	z.deleted++
	if z.deleteErr != nil {
		return z.deleteErr
	}
	return z.MockKeyStore.DeleteKey(ctx, tenantID, zoneName, keyType)
}

func newZeroTagService(t *testing.T, zeroTags int) (*DNSSECService, *zeroTagKeyStore) {
	t.Helper()
	svc, mock := createTestDNSSECServiceWithMock(t)
	store := &zeroTagKeyStore{MockKeyStore: mock, t: t, zeroTags: zeroTags}
	svc.keyStore = store
	return svc, store
}

func TestSignZone_RegeneratesAKeyWithKeyTagZero(t *testing.T) {
	svc, store := newZeroTagService(t, 1)

	// SignZone generates the zone's keys. The signer refuses a key tag of 0
	// as "bad key", so the key with tag 0 must not be the one it signs with.
	require.NoError(t, svc.SignZone(createTestZone()))
	assert.Equal(t, 3, store.generated, "the key with tag 0 is replaced by one more generation")
	assert.Equal(t, 1, store.deleted, "the key with tag 0 is deleted from the store")
}

func TestGenerateKeys_GivesUpWhenEveryKeyHasKeyTagZero(t *testing.T) {
	svc, store := newZeroTagService(t, maxKeyTagAttempts)

	_, _, err := svc.generateKeysXKMS("tenant", "example.com.", dns.ECDSAP256SHA256)
	require.ErrorIs(t, err, ErrKeyTagZero)
	assert.Equal(t, maxKeyTagAttempts, store.generated)
	assert.Equal(t, maxKeyTagAttempts, store.deleted)
}

func TestGenerateKeys_KeyTagZeroDeleteFailureIsReturned(t *testing.T) {
	svc, store := newZeroTagService(t, 1)
	deleteErr := errors.New("delete refused")
	store.deleteErr = deleteErr

	_, _, err := svc.generateKeysXKMS("tenant", "example.com.", dns.ECDSAP256SHA256)
	require.ErrorIs(t, err, deleteErr)
	assert.Equal(t, 1, store.generated)
}

func TestPrepareKeyRollover_RegeneratesAKeyWithKeyTagZero(t *testing.T) {
	svc, store := newZeroTagService(t, 0)
	_, _, err := svc.generateKeysXKMS("tenant", "example.com.", dns.ECDSAP256SHA256)
	require.NoError(t, err)
	store.zeroTags = 1

	key, err := svc.PrepareKeyRollover("tenant", "example.com.", "zsk")
	require.NoError(t, err)
	assert.NotZero(t, key.KeyTag())
	assert.Equal(t, 4, store.generated)
}
