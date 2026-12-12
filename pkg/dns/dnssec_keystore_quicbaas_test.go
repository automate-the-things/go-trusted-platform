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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"testing"

	quicbaas "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/kms"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	storagequicbaas "github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeKMS generates keys by name and records every delete. Methods the key
// store does not call are left to the embedded nil interface.
type fakeKMS struct {
	kms.Client
	deleteErr error
	deleted   []string
	getErr    error
	publicDER []byte
}

// GetPublicKey returns the DER-encoded public key, as the KMS does.
func (f *fakeKMS) GetPublicKey(ctx context.Context, keyID string) (*kms.GetPublicKeyResponse, error) {
	if f.getErr != nil {
		return nil, f.getErr
	}
	return &kms.GetPublicKeyResponse{KeyID: keyID, PublicKey: f.publicDER}, nil
}

// GetKey reports that every key exists, as GetSigner's existence check needs.
func (f *fakeKMS) GetKey(ctx context.Context, keyID string) (*kms.KeyInfo, error) {
	return &kms.KeyInfo{KeyID: keyID, Name: keyID}, nil
}

func (f *fakeKMS) GenerateKey(ctx context.Context, req *kms.GenerateKeyRequest) (*kms.GenerateKeyResponse, error) {
	return &kms.GenerateKeyResponse{KeyID: req.Name, Algorithm: req.Algorithm}, nil
}

func (f *fakeKMS) DeleteKey(ctx context.Context, keyID string) error {
	f.deleted = append(f.deleted, keyID)
	return f.deleteErr
}

type fakeSecurity struct {
	quicbaas.SecurityService
	kms *fakeKMS
}

func (f fakeSecurity) KMS() quicbaas.KMSClient { return f.kms }

// fakeKV records every metadata write.
type fakeKV struct {
	quicbaas.KVClient
	putErr  error
	getErr  error
	puts    []*service.PutRequest
	records map[uint64][]byte
	deletes []uint64
}

func (f *fakeKV) Put(ctx context.Context, req *service.PutRequest) (*service.PutResponse, error) {
	f.puts = append(f.puts, req)
	if f.putErr == nil {
		if f.records == nil {
			f.records = map[uint64][]byte{}
		}
		f.records[req.ID] = req.Data
	}
	return nil, f.putErr
}

func (f *fakeKV) Get(ctx context.Context, req *service.GetRequest) (*service.GetResponse, error) {
	if f.getErr != nil {
		return nil, f.getErr
	}
	data, ok := f.records[req.ID]
	return &service.GetResponse{ID: req.ID, Found: ok, Data: data}, nil
}

func (f *fakeKV) Delete(ctx context.Context, req *service.DeleteRequest) (*service.DeleteResponse, error) {
	f.deletes = append(f.deletes, req.ID)
	_, ok := f.records[req.ID]
	delete(f.records, req.ID)
	return &service.DeleteResponse{Deleted: ok}, nil
}

type fakeKeyStoreClient struct {
	quicbaas.Client
	security fakeSecurity
	kv       *fakeKV
}

func (f fakeKeyStoreClient) Security() quicbaas.SecurityService { return f.security }
func (f fakeKeyStoreClient) KV() quicbaas.KVClient              { return f.kv }

var (
	errTestGet    = errors.New("kms get public key failed")
	errTestPut    = errors.New("kv put failed")
	errTestDelete = errors.New("kms delete failed")
)

// newECDSAKMS returns a fake KMS whose keys have the public half of a fresh
// P-256 key, and that public key.
func newECDSAKMS(t *testing.T) (*fakeKMS, *ecdsa.PublicKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	publicDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	return &fakeKMS{publicDER: publicDER}, &key.PublicKey
}

func newTestKeyStore(t *testing.T, k *fakeKMS, kv *fakeKV) *QuicBaaSKMSKeyStore {
	t.Helper()
	return newKeyStoreOn(t, k, kv, newStartedStorage(t))
}

// newStartedStorage returns a started in-memory entity storage.
func newStartedStorage(t *testing.T) *storagequicbaas.MockStorage {
	t.Helper()
	ds := storagequicbaas.NewMockStorage()
	require.NoError(t, ds.Start(context.Background()))
	return ds
}

// newKeyStoreOn returns a key store whose metadata entities live in ds.
func newKeyStoreOn(t *testing.T, k *fakeKMS, kv *fakeKV, ds *storagequicbaas.MockStorage) *QuicBaaSKMSKeyStore {
	t.Helper()
	client := fakeKeyStoreClient{security: fakeSecurity{kms: k}, kv: kv}
	store, err := newQuicBaaSKMSKeyStoreOn(client, ds)
	require.NoError(t, err)
	return store
}

// entityCount is the number of metadata entities in the store's DAO.
func entityCount(t *testing.T, store *QuicBaaSKMSKeyStore) int {
	t.Helper()
	n, err := store.meta.Count(context.Background())
	require.NoError(t, err)
	return n
}

// newFailingKeyStore returns a key store whose metadata write fails.
func newFailingKeyStore(t *testing.T, deleteErr error) (*QuicBaaSKMSKeyStore, *fakeKMS) {
	t.Helper()
	k, _ := newECDSAKMS(t)
	k.deleteErr = deleteErr
	ds := newStartedStorage(t)
	ds.PutError = errTestPut
	return newKeyStoreOn(t, k, &fakeKV{putErr: errTestPut}, ds), k
}

// generations covers both key-generation paths that clean up after a
// failure: the metadata write fails in each.
func generations(t *testing.T) map[string]func(context.Context, *QuicBaaSKMSKeyStore) error {
	t.Helper()
	return map[string]func(context.Context, *QuicBaaSKMSKeyStore) error{
		"GenerateKSK": func(ctx context.Context, s *QuicBaaSKMSKeyStore) error {
			_, err := s.GenerateKSK(ctx, "tenant", "example.com.", dns.ECDSAP256SHA256)
			return err
		},
		"GenerateZSK": func(ctx context.Context, s *QuicBaaSKMSKeyStore) error {
			_, err := s.GenerateZSK(ctx, "tenant", "example.com.", dns.ECDSAP256SHA256)
			return err
		},
	}
}

func TestQuicBaaSKMSKeyStore_FailedStepDeletesTheKey(t *testing.T) {
	for name, generate := range generations(t) {
		t.Run(name, func(t *testing.T) {
			store, k := newFailingKeyStore(t, nil)

			err := generate(context.Background(), store)

			require.Error(t, err)
			assert.ErrorIs(t, err, errTestPut)
			var cleanup *CleanupError
			assert.False(t, errors.As(err, &cleanup), "a successful delete adds nothing to the error")
			assert.Len(t, k.deleted, 1, "the KMS key the failed generation created is deleted")
		})
	}
}

func TestQuicBaaSKMSKeyStore_FailedDeleteIsReported(t *testing.T) {
	for name, generate := range generations(t) {
		t.Run(name, func(t *testing.T) {
			store, _ := newFailingKeyStore(t, errTestDelete)

			err := generate(context.Background(), store)

			var dnssecErr *DNSSECError
			require.ErrorAs(t, err, &dnssecErr)
			var cleanup *CleanupError
			require.ErrorAs(t, err, &cleanup, "the orphaned KMS key must be reported")
			assert.ErrorIs(t, err, errTestPut, "the original failure is kept")
			assert.ErrorIs(t, err, errTestDelete, "the delete failure is kept")
		})
	}
}

func TestCleanupError(t *testing.T) {
	err := &CleanupError{Err: errTestPut, Cleanup: errTestDelete}
	assert.Equal(t, "kv put failed (cleanup failed: kms delete failed)", err.Error())
	assert.ErrorIs(t, err, errTestPut)
	assert.ErrorIs(t, err, errTestDelete)
}

func TestQuicBaaSKMSKeyStore_GenerateKSKPublishesTheKMSPublicKey(t *testing.T) {
	k, pub := newECDSAKMS(t)
	kv := &fakeKV{}
	store := newTestKeyStore(t, k, kv)

	dnskey, err := store.GenerateKSK(context.Background(), "tenant", "example.com.", dns.ECDSAP256SHA256)

	require.NoError(t, err)
	assert.Equal(t, ecdsaPublicKeyToBase64(pub), dnskey.PublicKey, "the DNSKEY must carry the key the KMS signs with")
	assert.Equal(t, uint16(dns.ZONE|dns.SEP), dnskey.Flags)
	assert.Empty(t, kv.puts, "no raw KV write")
	assert.Equal(t, 1, entityCount(t, store), "the key metadata is stored as an entity")
	assert.Empty(t, k.deleted)
}

func TestQuicBaaSKMSKeyStore_GetDNSKEYReadsBackItsOwnMetadata(t *testing.T) {
	k, _ := newECDSAKMS(t)
	kv := &fakeKV{}
	store := newTestKeyStore(t, k, kv)
	ctx := context.Background()

	generated, err := store.GenerateKSK(ctx, "a", "example.com.", dns.ECDSAP256SHA256)
	require.NoError(t, err)

	got, err := store.GetDNSKEY(ctx, "a", "example.com.", KeyTypeKSK)

	require.NoError(t, err)
	assert.Equal(t, generated.String(), got.String())
}

func TestQuicBaaSKMSKeyStore_GetSignerReadsBackItsOwnKey(t *testing.T) {
	k, pub := newECDSAKMS(t)
	store := newTestKeyStore(t, k, &fakeKV{})
	ctx := context.Background()

	_, err := store.GenerateKSK(ctx, "a", "example.com.", dns.ECDSAP256SHA256)
	require.NoError(t, err)

	for _, zone := range []string{"example.com.", "example.com"} {
		t.Run(zone, func(t *testing.T) {
			signer, err := store.GetSigner(ctx, "a", zone, KeyTypeKSK)

			require.NoError(t, err)
			require.NotNil(t, signer)
			got, ok := signer.Public().(*ecdsa.PublicKey)
			require.True(t, ok, "the signer carries an ECDSA public key")
			assert.True(t, got.Equal(pub), "the signer carries the KMS key's public half")
		})
	}
}

func TestQuicBaaSKMSKeyStore_DeleteKeyKeepsMetadataWhenTheReadFails(t *testing.T) {
	ctx := context.Background()
	id := dnssecKeyMetadataID("a", "example.com.", KeyTypeKSK)

	t.Run("get error", func(t *testing.T) {
		k, _ := newECDSAKMS(t)
		ds := newStartedStorage(t)
		store := newKeyStoreOn(t, k, &fakeKV{}, ds)
		_, err := store.GenerateKSK(ctx, "a", "example.com.", dns.ECDSAP256SHA256)
		require.NoError(t, err)
		saved := ds.GetAllData(dnssecKeyEntityType)[id]
		require.NotEmpty(t, saved)

		getErr := errors.New("entity get failed")
		ds.GetError = getErr
		err = store.DeleteKey(ctx, "a", "example.com.", KeyTypeKSK)
		ds.GetError = nil

		require.Error(t, err)
		assert.ErrorIs(t, err, getErr)
		assert.Empty(t, k.deleted, "no KMS key is deleted after a failed metadata read")
		assert.Equal(t, saved, ds.GetAllData(dnssecKeyEntityType)[id], "metadata is not deleted after a failed read")
	})

	t.Run("undecodable entity", func(t *testing.T) {
		k, _ := newECDSAKMS(t)
		ds := newStartedStorage(t)
		store := newKeyStoreOn(t, k, &fakeKV{}, ds)
		_, err := store.GenerateKSK(ctx, "a", "example.com.", dns.ECDSAP256SHA256)
		require.NoError(t, err)

		ds.SetData(dnssecKeyEntityType, id, []byte("{"))
		err = store.DeleteKey(ctx, "a", "example.com.", KeyTypeKSK)

		require.Error(t, err)
		assert.Empty(t, k.deleted, "no KMS key is deleted after a failed metadata read")
		assert.Equal(t, []byte("{"), ds.GetAllData(dnssecKeyEntityType)[id], "an undecodable entity is not deleted")
	})
}

func TestQuicBaaSKMSKeyStore_DeleteKeyWithNoMetadataSucceeds(t *testing.T) {
	k, _ := newECDSAKMS(t)
	kv := &fakeKV{}
	store := newTestKeyStore(t, k, kv)
	ctx := context.Background()

	_, err := store.GetDNSKEY(ctx, "a", "example.com.", KeyTypeKSK)
	assert.ErrorIs(t, err, ErrKeyMetadataNotFound)

	require.NoError(t, store.DeleteKey(ctx, "a", "example.com.", KeyTypeKSK))
	assert.Empty(t, kv.deletes, "no KV delete when there is no record")
}

func TestQuicBaaSKMSKeyStore_UnavailablePublicKeyDeletesTheKey(t *testing.T) {
	tests := map[string]struct {
		getErr    error
		publicDER []byte
		want      []error
	}{
		"GetPublicKey fails": {getErr: errTestGet, want: []error{ErrKMSKeyNotFound, errTestGet}},
		"empty public key":   {want: []error{ErrKMSKeyNotFound}},
		"unparsable DER":     {publicDER: []byte("not DER")},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			k := &fakeKMS{getErr: tc.getErr, publicDER: tc.publicDER}
			kv := &fakeKV{}
			store := newTestKeyStore(t, k, kv)

			_, err := store.GenerateZSK(context.Background(), "tenant", "example.com.", dns.ECDSAP256SHA256)

			var dnssecErr *DNSSECError
			require.ErrorAs(t, err, &dnssecErr)
			for _, want := range tc.want {
				assert.ErrorIs(t, err, want)
			}
			assert.Len(t, k.deleted, 1, "the KMS key without a usable public key is deleted")
			assert.Empty(t, kv.puts, "no metadata is stored for a deleted key")
			assert.Zero(t, entityCount(t, store), "no metadata is stored for a deleted key")
		})
	}
}

func TestQuicBaaSKMSKeyStore_FailedDNSKEYBuildDeletesTheKey(t *testing.T) {
	k := &fakeKMS{publicDER: dsaPublicKeyDER(t)}
	kv := &fakeKV{}
	store := newTestKeyStore(t, k, kv)

	_, err := store.GenerateKSK(context.Background(), "tenant", "example.com.", dns.ECDSAP256SHA256)

	var dnssecErr *DNSSECError
	require.ErrorAs(t, err, &dnssecErr)
	var unsupported *MessageError
	require.ErrorAs(t, err, &unsupported, "the key parses and fails in buildDNSKEY")
	assert.Len(t, k.deleted, 1, "the KMS key is deleted when its DNSKEY cannot be built")
	assert.Empty(t, kv.puts, "the metadata is written only after the DNSKEY is built")
	assert.Zero(t, entityCount(t, store), "the metadata is written only after the DNSKEY is built")
}

// dsaPublicKeyDER returns a DSA SubjectPublicKeyInfo (RFC 3279 §2.3.2) with
// toy parameters. It parses as a PKIX public key but no DNSKEY carries DSA,
// and building it takes no key generation, so it is also usable under
// GODEBUG=fips140=only, where X25519 is refused.
func dsaPublicKeyDER(t *testing.T) []byte {
	t.Helper()
	params, err := asn1.Marshal(struct{ P, Q, G *big.Int }{big.NewInt(23), big.NewInt(11), big.NewInt(4)})
	require.NoError(t, err)
	y, err := asn1.Marshal(big.NewInt(8))
	require.NoError(t, err)
	der, err := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}{
		Algorithm: pkix.AlgorithmIdentifier{
			Algorithm:  asn1.ObjectIdentifier{1, 2, 840, 10040, 4, 1}, // id-dsa
			Parameters: asn1.RawValue{FullBytes: params},
		},
		PublicKey: asn1.BitString{Bytes: y, BitLength: 8 * len(y)},
	})
	require.NoError(t, err)
	return der
}

// A second KSK for the same (tenant, zone) replaces the first, as the KMS
// key of the same name does; the unique compound index refuses a second
// entity for the tuple.
func TestQuicBaaSKMSKeyStore_SecondKSKReplacesTheFirst(t *testing.T) {
	ctx := context.Background()
	k, _ := newECDSAKMS(t)
	store := newTestKeyStore(t, k, &fakeKV{})

	_, err := store.GenerateKSK(ctx, "a", "example.com.", dns.ECDSAP256SHA256)
	require.NoError(t, err)
	first, err := store.findKeyMetadata(ctx, "a", "example.com.", KeyTypeKSK)
	require.NoError(t, err)

	second, pub2 := newECDSAKMS(t)
	k.publicDER = second.publicDER
	_, err = store.GenerateKSK(ctx, "a", "example.com.", dns.ECDSAP256SHA256)
	require.NoError(t, err)

	assert.Equal(t, 1, entityCount(t, store), "one KSK per (tenant, zone)")
	got, err := store.GetDNSKEY(ctx, "a", "example.com.", KeyTypeKSK)
	require.NoError(t, err)
	assert.Equal(t, ecdsaPublicKeyToBase64(pub2), got.PublicKey, "the second KSK replaces the first")
	stored, err := store.findKeyMetadata(ctx, "a", "example.com", KeyTypeKSK)
	require.NoError(t, err, "a zone name without its trailing dot names the same zone")
	assert.Equal(t, first.ID, stored.ID)

	// The entity ID is derived from the tuple, so a save replaces in place.
	assert.Equal(t, 1, entityCount(t, store))
}

// Tenant A's zone keys are not returned for tenant B's zone of the same
// name, and deleting B's key leaves A's.
func TestQuicBaaSKMSKeyStore_TenantsDoNotShareZoneKeys(t *testing.T) {
	ctx := context.Background()
	ds := newStartedStorage(t)
	kA, pubA := newECDSAKMS(t)
	kB, pubB := newECDSAKMS(t)
	storeA := newKeyStoreOn(t, kA, &fakeKV{}, ds)
	storeB := newKeyStoreOn(t, kB, &fakeKV{}, ds)

	_, err := storeA.GenerateKSK(ctx, "tenant-a", "example.com.", dns.ECDSAP256SHA256)
	require.NoError(t, err)

	_, err = storeB.GetDNSKEY(ctx, "tenant-b", "example.com.", KeyTypeKSK)
	assert.ErrorIs(t, err, ErrKeyMetadataNotFound, "tenant A's key is not returned for tenant B")

	_, err = storeB.GenerateKSK(ctx, "tenant-b", "example.com.", dns.ECDSAP256SHA256)
	require.NoError(t, err)
	assert.Equal(t, 2, entityCount(t, storeA))

	gotA, err := storeB.GetDNSKEY(ctx, "tenant-a", "example.com.", KeyTypeKSK)
	require.NoError(t, err)
	assert.Equal(t, ecdsaPublicKeyToBase64(pubA), gotA.PublicKey)
	gotB, err := storeA.GetDNSKEY(ctx, "tenant-b", "example.com.", KeyTypeKSK)
	require.NoError(t, err)
	assert.Equal(t, ecdsaPublicKeyToBase64(pubB), gotB.PublicKey)

	require.NoError(t, storeB.DeleteKey(ctx, "tenant-b", "example.com.", KeyTypeKSK))
	_, err = storeB.GetDNSKEY(ctx, "tenant-b", "example.com.", KeyTypeKSK)
	assert.ErrorIs(t, err, ErrKeyMetadataNotFound)
	gotA, err = storeA.GetDNSKEY(ctx, "tenant-a", "example.com.", KeyTypeKSK)
	require.NoError(t, err, "deleting tenant B's key leaves tenant A's")
	assert.Equal(t, ecdsaPublicKeyToBase64(pubA), gotA.PublicKey)
	assert.Equal(t, 1, entityCount(t, storeA))
}

// TestNewQuicBaaSKMSKeyStore_EntitiesGoThroughTheClientKV: the public
// constructor keeps the metadata entities in the client's KV service under
// their own entity type and an ID derived from (tenant, zone, key type), in
// a build with no qrdb DAO codec compiled in (#2419).
func TestNewQuicBaaSKMSKeyStore_EntitiesGoThroughTheClientKV(t *testing.T) {
	ctx := context.Background()
	k, pub := newECDSAKMS(t)
	kv := &fakeKV{}
	store, err := NewQuicBaaSKMSKeyStore(fakeKeyStoreClient{security: fakeSecurity{kms: k}, kv: kv})
	require.NoError(t, err)

	_, err = store.GenerateKSK(ctx, "a", "example.com.", dns.ECDSAP256SHA256)
	require.NoError(t, err)

	require.Len(t, kv.puts, 1)
	assert.Equal(t, dnssecKeyEntityType, kv.puts[0].EntityType)
	assert.Equal(t, dnssecKeyMetadataID("a", "example.com", KeyTypeKSK), kv.puts[0].ID)

	got, err := store.GetDNSKEY(ctx, "a", "example.com", KeyTypeKSK)
	require.NoError(t, err)
	assert.Equal(t, ecdsaPublicKeyToBase64(pub), got.PublicKey)
}

// TestQuicBaaSKMSKeyStore_EntityIDCollisionIsRefused: an entity stored under
// this tuple's ID that names another tuple is never overwritten or returned.
func TestQuicBaaSKMSKeyStore_EntityIDCollisionIsRefused(t *testing.T) {
	ctx := context.Background()
	k, _ := newECDSAKMS(t)
	ds := newStartedStorage(t)
	id := dnssecKeyMetadataID("a", "example.com.", KeyTypeKSK)
	foreign, err := json.Marshal(&DNSSECKeyMetadata{
		ID: id, KeyID: "other", TenantID: "b", ZoneName: "example.com.", Zone: "example.com", KeyType: KeyTypeKSK,
	})
	require.NoError(t, err)
	ds.SetData(dnssecKeyEntityType, id, foreign)
	store := newKeyStoreOn(t, k, &fakeKV{}, ds)

	_, err = store.GetDNSKEY(ctx, "a", "example.com.", KeyTypeKSK)
	assert.ErrorIs(t, err, ErrKeyMetadataMismatch)

	_, err = store.GenerateKSK(ctx, "a", "example.com.", dns.ECDSAP256SHA256)
	assert.ErrorIs(t, err, ErrKeyMetadataMismatch)
	assert.Len(t, k.deleted, 1, "the new KMS key is deleted when its metadata cannot be stored")
	assert.Equal(t, foreign, ds.GetAllData(dnssecKeyEntityType)[id], "the other tuple's entity is kept")
}

// writeLegacyKeyMetadata turns the tuple's entity into the record an earlier
// release wrote (no id or zone field, entity type dnssec_key_metadata at
// keyIDToEntityID of the key ID) and returns the legacy entity ID.
func writeLegacyKeyMetadata(t *testing.T, store *QuicBaaSKMSKeyStore, ds *storagequicbaas.MockStorage, tenantID, zoneName string, keyType KeyType) uint64 {
	t.Helper()
	ctx := context.Background()
	id := dnssecKeyMetadataID(tenantID, zoneName, keyType)
	var record map[string]any
	require.NoError(t, json.Unmarshal(ds.GetAllData(dnssecKeyEntityType)[id], &record))
	delete(record, "id")
	delete(record, "zone")
	data, err := json.Marshal(record)
	require.NoError(t, err)
	legacyID := keyIDToEntityID(makeKeyID(tenantID, zoneName, keyType))
	ds.SetData(dnssecLegacyKeyEntityType, legacyID, data)
	require.NoError(t, store.meta.Delete(ctx, &DNSSECKeyMetadata{ID: id}))
	require.Zero(t, entityCount(t, store))
	return legacyID
}

func TestQuicBaaSKMSKeyStore_LegacyMetadataIsFoundAndMoved(t *testing.T) {
	ctx := context.Background()
	k, _ := newECDSAKMS(t)
	ds := newStartedStorage(t)
	store := newKeyStoreOn(t, k, &fakeKV{}, ds)
	generated, err := store.GenerateKSK(ctx, "a", "example.com.", dns.ECDSAP256SHA256)
	require.NoError(t, err)
	legacyID := writeLegacyKeyMetadata(t, store, ds, "a", "example.com.", KeyTypeKSK)

	got, err := store.GetDNSKEY(ctx, "a", "example.com.", KeyTypeKSK)
	require.NoError(t, err, "a key whose metadata an earlier release wrote keeps it")
	assert.Equal(t, generated.String(), got.String())

	id := dnssecKeyMetadataID("a", "example.com.", KeyTypeKSK)
	moved, err := store.meta.Get(ctx, id)
	require.NoError(t, err, "the legacy record is moved to the tuple's entity")
	assert.Equal(t, id, moved.ID)
	assert.Equal(t, "example.com", moved.Zone)
	assert.NotContains(t, ds.GetAllData(dnssecLegacyKeyEntityType), legacyID, "the legacy record is removed once moved")

	assert.True(t, store.KeyExists(ctx, "a", "example.com", KeyTypeKSK))
}

func TestQuicBaaSKMSKeyStore_DeleteKeyRemovesLegacyMetadata(t *testing.T) {
	ctx := context.Background()
	k, _ := newECDSAKMS(t)
	ds := newStartedStorage(t)
	store := newKeyStoreOn(t, k, &fakeKV{}, ds)
	_, err := store.GenerateKSK(ctx, "a", "example.com.", dns.ECDSAP256SHA256)
	require.NoError(t, err)
	legacyID := writeLegacyKeyMetadata(t, store, ds, "a", "example.com.", KeyTypeKSK)

	require.NoError(t, store.DeleteKey(ctx, "a", "example.com.", KeyTypeKSK))
	assert.NotContains(t, ds.GetAllData(dnssecLegacyKeyEntityType), legacyID)
	assert.Zero(t, entityCount(t, store))
	_, err = store.GetDNSKEY(ctx, "a", "example.com.", KeyTypeKSK)
	assert.ErrorIs(t, err, ErrKeyMetadataNotFound)
}

func TestQuicBaaSKMSKeyStore_ForeignLegacyRecordIsNotFound(t *testing.T) {
	ctx := context.Background()
	k, _ := newECDSAKMS(t)
	ds := newStartedStorage(t)
	legacyID := keyIDToEntityID(makeKeyID("a", "example.com.", KeyTypeKSK))
	foreign, err := json.Marshal(map[string]any{
		"key_id": "other", "tenant_id": "b", "zone_name": "example.com.", "key_type": string(KeyTypeKSK),
	})
	require.NoError(t, err)
	ds.SetData(dnssecLegacyKeyEntityType, legacyID, foreign)
	store := newKeyStoreOn(t, k, &fakeKV{}, ds)

	_, err = store.GetDNSKEY(ctx, "a", "example.com.", KeyTypeKSK)
	assert.ErrorIs(t, err, ErrKeyMetadataNotFound, "another tuple's legacy record is not this tuple's")

	_, err = store.GenerateKSK(ctx, "a", "example.com.", dns.ECDSAP256SHA256)
	require.NoError(t, err, "another tuple's legacy record does not block a save")
	require.NoError(t, store.DeleteKey(ctx, "a", "example.com.", KeyTypeKSK))
	assert.Equal(t, foreign, ds.GetAllData(dnssecLegacyKeyEntityType)[legacyID], "another tuple's legacy record is kept")
}

func TestDNSSECKeyMetadataID_TenantsWithTheSameZoneDoNotCollide(t *testing.T) {
	idA := dnssecKeyMetadataID("tenant-a", "example.com.", KeyTypeKSK)
	idB := dnssecKeyMetadataID("tenant-b", "example.com.", KeyTypeKSK)
	assert.NotEqual(t, idA, idB)
	assert.NotEqual(t, idA, dnssecKeyMetadataID("tenant-a", "example.com.", KeyTypeZSK))
	assert.Equal(t, idA, dnssecKeyMetadataID("tenant-a", "example.com", KeyTypeKSK), "the trailing dot names one zone")

	sum := sha256.Sum256([]byte("tenant-a\x00example.com\x00" + string(KeyTypeKSK)))
	assert.Equal(t, binary.BigEndian.Uint64(sum[:8]), idA, "the ID is a SHA-256 prefix of the NUL-separated tuple")
}

// The qrdb entities are the only metadata store: a store with no entity
// storage is refused.
func TestNewQuicBaaSKMSKeyStoreOn_NilStorageIsRefused(t *testing.T) {
	k, _ := newECDSAKMS(t)
	client := fakeKeyStoreClient{security: fakeSecurity{kms: k}, kv: &fakeKV{}}
	store, err := newQuicBaaSKMSKeyStoreOn(client, nil)
	assert.ErrorIs(t, err, ErrKeyStoreNil)
	assert.Nil(t, store)
}
