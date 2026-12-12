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
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"

	quicbaas "github.com/jeremyhahn/go-quicbaas/sdk/go"
	ddbcrypto "github.com/jeremyhahn/go-quicbaas/sdk/go/client/crypto"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/kms"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	storagequicbaas "github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/miekg/dns"
)

const (
	// dnssecKeyEntityType is the qrdb entity type of DNSSECKeyMetadata.
	dnssecKeyEntityType = "dnssec_keys"

	// dnssecLegacyKeyEntityType is the entity type earlier releases stored
	// key metadata under, at keyIDToEntityID of the key ID.
	dnssecLegacyKeyEntityType = "dnssec_key_metadata"
)

// QuicBaaSKMSKeyStore implements DNSSECKeyStore using QuicBaaS's KMS service.
// This implementation uses the QuicBaaS SDK for all key operations, providing
// enterprise-grade key management with support for HSM-backed keys.
//
// Architecture:
//   - Key generation: Uses QuicBaaS KMS for secure key generation and storage
//   - Signing operations: Uses QuicBaaS Crypto client for signing
//   - Public key storage: Stores public key metadata as qrdb entities for DNSKEY construction
//
// Note: This implementation requires that the public key be provided externally
// during key generation since the QuicBaaS KMS SDK does not currently expose
// public key retrieval. The public key is stored in the metadata entity alongside
// the KMS key reference.
type QuicBaaSKMSKeyStore struct {
	client quicbaas.Client

	// meta holds the key metadata as entities on the storage/quicbaas
	// GenericDAO (ruling 1372 row 8, #2419), the only metadata store.
	meta *storagequicbaas.GenericDAO[*DNSSECKeyMetadata]

	// legacy reads the records earlier releases wrote (entity type
	// dnssecLegacyKeyEntityType at keyIDToEntityID), so their keys keep
	// their metadata; a record read is moved to meta.
	legacy *storagequicbaas.GenericDAO[*DNSSECKeyMetadata]
}

// DNSSECKeyMetadata stores public key information for DNSKEY construction.
// It is a DAO entity whose ID is derived from (TenantID, Zone, KeyType)
// (dnssecKeyMetadataID), so one tenant holds at most one key of a type per
// zone, a save replaces it in place, and a read checks that the entity found
// is the tuple's own, so a hash collision is refused rather than returned.
type DNSSECKeyMetadata struct {
	ID           uint64           `json:"id"`
	KeyID        string           `json:"key_id"`
	Algorithm    kms.KeyAlgorithm `json:"algorithm"`
	DNSSECAlg    uint8            `json:"dnssec_algorithm"`
	Flags        uint16           `json:"flags"`
	PublicKeyPEM string           `json:"public_key_pem"`
	ZoneName     string           `json:"zone_name"`
	TenantID     string           `json:"tenant_id" index:"true"`
	// Zone is ZoneName without its trailing dot: the indexed lookup key,
	// so "example.com" and "example.com." name one zone.
	Zone    string  `json:"zone" index:"true"`
	KeyType KeyType `json:"key_type"`
}

// EntityID implements the qrdb Entity interface.
func (m *DNSSECKeyMetadata) EntityID() uint64 { return m.ID }

// SetEntityID implements the qrdb Entity interface.
func (m *DNSSECKeyMetadata) SetEntityID(id uint64) { m.ID = id }

// keyIDToEntityID is the entity ID earlier releases used for a key's
// metadata record (SHA-256 of the key ID, first 8 bytes), under the entity
// type dnssecLegacyKeyEntityType; findKeyMetadata reads such a record there
// and moves it to its dnssecKeyMetadataID entity.
func keyIDToEntityID(keyID string) uint64 {
	hash := sha256.Sum256([]byte(keyID))
	return binary.BigEndian.Uint64(hash[:8])
}

// dnssecKeyMetadataID is the entity ID of a (tenant, zone, key type) tuple:
// the first 8 bytes of SHA-256 over the three fields, NUL-separated, with
// the zone's trailing dot dropped so "example.com" and "example.com." name
// one entity. The hash is collision-resistant, so a tenant cannot choose a
// zone name whose ID occupies another tenant's tuple.
func dnssecKeyMetadataID(tenantID, zoneName string, keyType KeyType) uint64 {
	sum := sha256.Sum256([]byte(tenantID + "\x00" + dnssecKeyZone(zoneName) + "\x00" + string(keyType)))
	if id := binary.BigEndian.Uint64(sum[:8]); id != 0 {
		return id
	}
	return 1 // the DAO assigns a fresh ID to 0
}

// matches reports whether m is the metadata of the (tenant, zone, key type)
// tuple, and otherwise returns ErrKeyMetadataMismatch naming what it holds.
func (m *DNSSECKeyMetadata) matches(tenantID, zoneName string, keyType KeyType) error {
	if m.TenantID == tenantID && m.KeyType == keyType &&
		dnssecKeyZone(m.ZoneName) == dnssecKeyZone(zoneName) {
		return nil
	}
	return &DetailError{
		Err: ErrKeyMetadataMismatch,
		Detail: fmt.Sprintf(" (stored tenant %q, zone %q, key type %q)",
			m.TenantID, m.ZoneName, m.KeyType),
	}
}

// dnssecKeyZone is the index form of a zone name.
func dnssecKeyZone(zoneName string) string {
	return strings.TrimSuffix(zoneName, ".")
}

// NewQuicBaaSKMSKeyStore creates a new QuicBaaS KMS-backed DNSSEC key store.
// The key metadata is kept as qrdb entities on the client's DataStore.
func NewQuicBaaSKMSKeyStore(client quicbaas.Client) (*QuicBaaSKMSKeyStore, error) {
	if client == nil {
		return nil, ErrKeyStoreNil
	}
	storage, err := storagequicbaas.NewSDKStorage(client)
	if err != nil {
		return nil, &WrappedError{Msg: "failed to create the DNSSEC key metadata storage", Err: err}
	}
	if err := storage.Start(context.Background()); err != nil {
		return nil, &WrappedError{Msg: "failed to start the DNSSEC key metadata storage", Err: err}
	}
	return newQuicBaaSKMSKeyStoreOn(client, storage)
}

// newQuicBaaSKMSKeyStoreOn creates a key store whose metadata entities live
// in storage. A nil storage is refused: the entities are the only store.
func newQuicBaaSKMSKeyStoreOn(client quicbaas.Client, storage storagequicbaas.Storage) (*QuicBaaSKMSKeyStore, error) {
	if client == nil {
		return nil, ErrKeyStoreNil
	}
	if storage == nil {
		return nil, &WrappedError{Msg: "DNSSEC key metadata storage is required", Err: ErrKeyStoreNil}
	}
	newEntity := func() *DNSSECKeyMetadata { return &DNSSECKeyMetadata{} }
	meta := storagequicbaas.NewGenericDAO[*DNSSECKeyMetadata](storage, dnssecKeyEntityType,
		newEntity, logging.DefaultLogger())
	legacy := storagequicbaas.NewGenericDAO[*DNSSECKeyMetadata](storage, dnssecLegacyKeyEntityType,
		newEntity, logging.DefaultLogger())
	return &QuicBaaSKMSKeyStore{client: client, meta: meta, legacy: legacy}, nil
}

// abandonKey deletes the KMS key a failed generation step left behind and
// returns cause. A failed delete is joined to cause as a CleanupError, so an
// orphaned KMS key is reported to the caller rather than silently kept.
func (s *QuicBaaSKMSKeyStore) abandonKey(ctx context.Context, keyID string, cause error) error {
	if err := s.client.Security().KMS().DeleteKey(ctx, keyID); err != nil {
		return &CleanupError{
			Err:     cause,
			Cleanup: &WrappedError{Msg: "failed to delete KMS key " + keyID, Err: err},
		}
	}
	return cause
}

// =============================================================================
// QuicBaaSKMSKeyStore Implementation
// =============================================================================

// GenerateKSK generates a new Key Signing Key for the specified tenant and zone.
func (s *QuicBaaSKMSKeyStore) GenerateKSK(ctx context.Context, tenantID, zoneName string, algorithm uint8) (*dns.DNSKEY, error) {
	return s.generateKey(ctx, tenantID, zoneName, KeyTypeKSK, algorithm, 257)
}

// GenerateZSK generates a new Zone Signing Key for the specified tenant and zone.
func (s *QuicBaaSKMSKeyStore) GenerateZSK(ctx context.Context, tenantID, zoneName string, algorithm uint8) (*dns.DNSKEY, error) {
	return s.generateKey(ctx, tenantID, zoneName, KeyTypeZSK, algorithm, 256)
}

// generateKey generates a DNSSEC key with the specified parameters using QuicBaaS KMS.
func (s *QuicBaaSKMSKeyStore) generateKey(ctx context.Context, tenantID, zoneName string, keyType KeyType, algorithm uint8, flags uint16) (*dns.DNSKEY, error) {
	const op = "GenerateKey"
	keyID := makeKeyID(tenantID, zoneName, keyType)

	genResp, err := s.generateKMSKey(ctx, keyID, algorithm)
	if err != nil {
		return nil, &DNSSECError{Op: op, Zone: zoneName, Err: err}
	}

	// The DNSKEY must carry the public half of the key the KMS signs with.
	pubKey, err := s.kmsPublicKey(ctx, keyID)
	if err != nil {
		return nil, &DNSSECError{Op: op, Zone: zoneName, Err: s.abandonKey(ctx, keyID, err)}
	}

	dnskey, err := s.publishKey(ctx, keyID, newKeyMetadata(genResp, tenantID, zoneName, keyType, algorithm, flags), pubKey)
	if err != nil {
		return nil, &DNSSECError{Op: op, Zone: zoneName, Err: s.abandonKey(ctx, keyID, err)}
	}
	return dnskey, nil
}

// generateKMSKey asks the KMS for a signing key named keyID of the algorithm
// that matches the DNSSEC algorithm.
func (s *QuicBaaSKMSKeyStore) generateKMSKey(ctx context.Context, keyID string, algorithm uint8) (*kms.GenerateKeyResponse, error) {
	keyAlg, err := dnssecAlgorithmToQuicBaaSAlgorithm(algorithm)
	if err != nil {
		return nil, err
	}

	genResp, err := s.client.Security().KMS().GenerateKey(ctx, &kms.GenerateKeyRequest{
		Name:      keyID,
		Algorithm: keyAlg,
		Usage:     []kms.KeyUsage{kms.KeyUsageSign, kms.KeyUsageVerify},
	})
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrKMSKeyGeneration, Cause: &DetailError{Err: err, Detail: " (algorithm: " + keyAlg.String() + ")"}}
	}
	return genResp, nil
}

// kmsPublicKey returns the public half of the KMS key keyID, which the KMS
// returns DER-encoded (RFC 5280 SubjectPublicKeyInfo).
func (s *QuicBaaSKMSKeyStore) kmsPublicKey(ctx context.Context, keyID string) (crypto.PublicKey, error) {
	resp, err := s.client.Security().KMS().GetPublicKey(ctx, keyID)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrKMSKeyNotFound, Cause: err}
	}
	if resp == nil || len(resp.PublicKey) == 0 {
		return nil, &DetailError{Err: ErrKMSKeyNotFound, Detail: ": no public key for " + keyID}
	}

	pubKey, err := x509.ParsePKIXPublicKey(resp.PublicKey)
	if err != nil {
		return nil, &WrappedError{Msg: "failed to parse the KMS public key of " + keyID, Err: err}
	}
	return pubKey, nil
}

// newKeyMetadata describes a key the KMS has just generated; publishKey adds
// its public key.
func newKeyMetadata(genResp *kms.GenerateKeyResponse, tenantID, zoneName string, keyType KeyType, algorithm uint8, flags uint16) *DNSSECKeyMetadata {
	return &DNSSECKeyMetadata{
		KeyID:     genResp.KeyID,
		Algorithm: genResp.Algorithm,
		DNSSECAlg: algorithm,
		Flags:     flags,
		ZoneName:  zoneName,
		Zone:      dnssecKeyZone(zoneName),
		TenantID:  tenantID,
		KeyType:   keyType,
	}
}

// publishKey builds the DNSKEY for pubKey and then stores the key's metadata.
// The DNSKEY is built first, so no step can fail after the metadata is
// written: on an error nothing is stored and the caller deletes the KMS key.
func (s *QuicBaaSKMSKeyStore) publishKey(ctx context.Context, keyID string, metadata *DNSSECKeyMetadata, pubKey crypto.PublicKey) (*dns.DNSKEY, error) {
	dnskey, err := buildDNSKEY(metadata.ZoneName, pubKey, metadata.DNSSECAlg, metadata.Flags)
	if err != nil {
		return nil, &WrappedError{Msg: "failed to build DNSKEY", Err: err}
	}

	metadata.PublicKeyPEM, err = encodePublicKeyToPEM(pubKey)
	if err != nil {
		return nil, &WrappedError{Msg: "failed to encode public key", Err: err}
	}

	if err := s.storeKeyMetadata(ctx, keyID, metadata); err != nil {
		return nil, &WrappedError{Msg: "failed to store key metadata", Err: err}
	}
	return dnskey, nil
}

// storeKeyMetadata saves metadata. A key generated again for the same
// (tenant, zone, key type) replaces the KMS key of the same name, so its
// metadata replaces the stored entity: it takes the stored entity's ID.
func (s *QuicBaaSKMSKeyStore) storeKeyMetadata(ctx context.Context, _ string, metadata *DNSSECKeyMetadata) error {
	return s.saveKeyMetadata(ctx, metadata)
}

// saveKeyMetadata saves metadata under its tuple's entity ID, replacing the
// tuple's earlier key. An entity under that ID that names another tuple (a
// hash collision) is kept and the save is refused with ErrKeyMetadataMismatch.
func (s *QuicBaaSKMSKeyStore) saveKeyMetadata(ctx context.Context, metadata *DNSSECKeyMetadata) error {
	metadata.Zone = dnssecKeyZone(metadata.ZoneName)
	metadata.ID = dnssecKeyMetadataID(metadata.TenantID, metadata.ZoneName, metadata.KeyType)
	switch _, err := s.findKeyMetadata(ctx, metadata.TenantID, metadata.ZoneName, metadata.KeyType); {
	case err == nil, errors.Is(err, ErrKeyMetadataNotFound):
	default:
		return err
	}
	return s.meta.Save(ctx, metadata)
}

// GetSigner returns a crypto.Signer for the specified tenant, zone, and key type.
func (s *QuicBaaSKMSKeyStore) GetSigner(ctx context.Context, tenantID, zoneName string, keyType KeyType) (crypto.Signer, error) {
	keyID := makeKeyID(tenantID, zoneName, keyType)

	// Verify the key exists
	keyInfo, err := s.client.Security().KMS().GetKey(ctx, keyID)
	if err != nil {
		return nil, &DNSSECError{
			Op:   "GetSigner",
			Zone: zoneName,
			Err:  &SentinelCauseError{Sentinel: ErrKMSKeyNotFound, Cause: err},
		}
	}

	if keyInfo == nil {
		return nil, &DNSSECError{
			Op:   "GetSigner",
			Zone: zoneName,
			Err:  ErrKMSKeyNotFound,
		}
	}

	// Get the stored metadata to retrieve the public key
	metadata, err := s.getKeyMetadata(ctx, tenantID, zoneName, keyType)
	if err != nil {
		return nil, &DNSSECError{
			Op:   "GetSigner",
			Zone: zoneName,
			Err:  &WrappedError{Msg: "failed to get key metadata", Err: err},
		}
	}

	// Parse the public key from PEM
	pubKey, err := parsePublicKeyFromPEM(metadata.PublicKeyPEM, quicbaasAlgorithmToString(metadata.Algorithm))
	if err != nil {
		return nil, &DNSSECError{
			Op:   "GetSigner",
			Zone: zoneName,
			Err:  &WrappedError{Msg: "failed to parse public key", Err: err},
		}
	}

	// Create a signer wrapper that uses the QuicBaaS Crypto client
	signer := &quicbaasKMSSigner{
		client:    s.client,
		keyID:     keyID,
		algorithm: keyInfo.Algorithm,
		publicKey: pubKey,
	}

	return signer, nil
}

// GetDNSKEY retrieves the DNSKEY record for the specified tenant, zone, and key type.
func (s *QuicBaaSKMSKeyStore) GetDNSKEY(ctx context.Context, tenantID, zoneName string, keyType KeyType) (*dns.DNSKEY, error) {
	// Get key metadata
	metadata, err := s.getKeyMetadata(ctx, tenantID, zoneName, keyType)
	if err != nil {
		return nil, &DNSSECError{
			Op:   "GetDNSKEY",
			Zone: zoneName,
			Err:  &SentinelCauseError{Sentinel: ErrKMSKeyNotFound, Cause: err},
		}
	}

	// Parse the public key from PEM
	pubKey, err := parsePublicKeyFromPEM(metadata.PublicKeyPEM, quicbaasAlgorithmToString(metadata.Algorithm))
	if err != nil {
		return nil, &DNSSECError{
			Op:   "GetDNSKEY",
			Zone: zoneName,
			Err:  &WrappedError{Msg: "failed to parse public key", Err: err},
		}
	}

	// Build the DNSKEY record using stored metadata
	dnskey, err := buildDNSKEY(zoneName, pubKey, metadata.DNSSECAlg, metadata.Flags)
	if err != nil {
		return nil, &DNSSECError{
			Op:   "GetDNSKEY",
			Zone: zoneName,
			Err:  err,
		}
	}

	return dnskey, nil
}

// KeyExists checks if a key exists for the specified tenant, zone, and key type.
func (s *QuicBaaSKMSKeyStore) KeyExists(ctx context.Context, tenantID, zoneName string, keyType KeyType) bool {
	keyID := makeKeyID(tenantID, zoneName, keyType)

	keyInfo, err := s.client.Security().KMS().GetKey(ctx, keyID)
	if err != nil {
		return false
	}

	return keyInfo != nil
}

// DeleteKey removes a key from the store for the specified tenant.
func (s *QuicBaaSKMSKeyStore) DeleteKey(ctx context.Context, tenantID, zoneName string, keyType KeyType) error {
	keyID := makeKeyID(tenantID, zoneName, keyType)

	// Read the metadata before the irreversible KMS deletion, so a failed
	// read deletes nothing, KMS key included. The qrdb entity is found by
	// tenant, zone and key type; an entity that belongs to another tuple
	// is refused by the read and stays in place.
	var entity *DNSSECKeyMetadata
	m, err := s.findKeyMetadata(ctx, tenantID, zoneName, keyType)
	switch {
	case err == nil:
		entity = m
	case !errors.Is(err, ErrKeyMetadataNotFound):
		return &DNSSECError{
			Op:   "DeleteKey",
			Zone: zoneName,
			Err:  &WrappedError{Msg: "failed to read metadata; KMS key kept", Err: err},
		}
	}

	// Delete the KMS key
	err = s.client.Security().KMS().DeleteKey(ctx, keyID)
	if err != nil {
		return &DNSSECError{
			Op:   "DeleteKey",
			Zone: zoneName,
			Err:  &WrappedError{Msg: "failed to delete KMS key", Err: err},
		}
	}

	// The KMS key is already deleted from here on; metadata left behind by
	// a failed delete can be cleaned up later.
	if entity != nil {
		if err := s.meta.Delete(ctx, entity); err != nil {
			return &DNSSECError{
				Op:   "DeleteKey",
				Zone: zoneName,
				Err:  &WrappedError{Msg: "KMS key deleted but failed to delete metadata", Err: err},
			}
		}
	}
	// A legacy record a move on read could not delete would otherwise be
	// found again, and moved back, once the tuple's entity is gone.
	legacy, err := s.findLegacyKeyMetadata(ctx, tenantID, zoneName, keyType)
	if err == nil {
		err = s.legacy.Delete(ctx, legacy)
	}
	if err != nil && !errors.Is(err, ErrKeyMetadataNotFound) {
		return &DNSSECError{
			Op:   "DeleteKey",
			Zone: zoneName,
			Err:  &WrappedError{Msg: "KMS key deleted but failed to delete legacy metadata", Err: err},
		}
	}
	return nil
}

// =============================================================================
// Helper methods
// =============================================================================

// getKeyMetadata returns the metadata entity of the key (tenantID,
// zoneName, keyType).
func (s *QuicBaaSKMSKeyStore) getKeyMetadata(ctx context.Context, tenantID, zoneName string, keyType KeyType) (*DNSSECKeyMetadata, error) {
	return s.findKeyMetadata(ctx, tenantID, zoneName, keyType)
}

// findKeyMetadata reads the entity at the tuple's ID, dnssecKeyMetadataID
// (tenantID, zoneName, keyType), and returns it once it is checked to be
// that tuple's own, so tenant A's key for a zone is never returned for
// tenant B's zone of the same name. With no entity there it reads the record
// an earlier release wrote (findLegacyKeyMetadata) and moves it to the
// tuple's entity, so a key generated before the move keeps its metadata.
func (s *QuicBaaSKMSKeyStore) findKeyMetadata(ctx context.Context, tenantID, zoneName string, keyType KeyType) (*DNSSECKeyMetadata, error) {
	m, err := s.meta.Get(ctx, dnssecKeyMetadataID(tenantID, zoneName, keyType))
	switch {
	case err == nil:
		if err := m.matches(tenantID, zoneName, keyType); err != nil {
			return nil, err
		}
		return m, nil
	case !isMetadataNotFound(err):
		return nil, &WrappedError{Msg: "failed to get key metadata", Err: err}
	}

	m, err = s.findLegacyKeyMetadata(ctx, tenantID, zoneName, keyType)
	if err != nil {
		return nil, err
	}
	legacyID := m.ID
	m.Zone = dnssecKeyZone(m.ZoneName)
	m.ID = dnssecKeyMetadataID(tenantID, zoneName, keyType)
	if err := s.meta.Save(ctx, m); err != nil {
		return nil, &WrappedError{Msg: "failed to move legacy key metadata", Err: err}
	}
	// The tuple's entity is read first from here on, and DeleteKey removes a
	// legacy record left behind, so a failed delete here loses nothing.
	_ = s.legacy.Delete(ctx, &DNSSECKeyMetadata{ID: legacyID})
	return m, nil
}

// findLegacyKeyMetadata reads the record an earlier release wrote for the
// tuple: entity type dnssecLegacyKeyEntityType at keyIDToEntityID of the key
// ID. Its key ID joins tenant and zone with "_", so a record there that names
// another tuple is not this tuple's and reads as ErrKeyMetadataNotFound. The
// record returned carries its legacy entity ID.
func (s *QuicBaaSKMSKeyStore) findLegacyKeyMetadata(ctx context.Context, tenantID, zoneName string, keyType KeyType) (*DNSSECKeyMetadata, error) {
	legacyID := keyIDToEntityID(makeKeyID(tenantID, zoneName, keyType))
	m, err := s.legacy.Get(ctx, legacyID)
	if err != nil {
		if isMetadataNotFound(err) {
			return nil, ErrKeyMetadataNotFound
		}
		return nil, &WrappedError{Msg: "failed to get legacy key metadata", Err: err}
	}
	if m.matches(tenantID, zoneName, keyType) != nil {
		return nil, ErrKeyMetadataNotFound
	}
	m.ID = legacyID
	return m, nil
}

// isMetadataNotFound reports whether err is the DAO's not-found error.
func isMetadataNotFound(err error) bool {
	var notFound storagequicbaas.ErrNotFound
	return errors.As(err, &notFound) || storagequicbaas.IsNotFound(err)
}

// =============================================================================
// quicbaasKMSSigner implements crypto.Signer using the QuicBaaS Crypto client
// =============================================================================

// quicbaasKMSSigner wraps the QuicBaaS Crypto client to implement crypto.Signer.
type quicbaasKMSSigner struct {
	client    quicbaas.Client
	keyID     string
	algorithm kms.KeyAlgorithm
	publicKey crypto.PublicKey
}

// Public returns the public key.
func (s *quicbaasKMSSigner) Public() crypto.PublicKey {
	return s.publicKey
}

// Sign signs the digest using the QuicBaaS Crypto client.
func (s *quicbaasKMSSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	ctx := context.Background()

	// Determine hash algorithm from SignerOpts
	hashAlg := ddbcrypto.HashSHA256
	if opts != nil {
		switch opts.HashFunc() {
		case crypto.SHA256:
			hashAlg = ddbcrypto.HashSHA256
		case crypto.SHA384:
			hashAlg = ddbcrypto.HashSHA384
		case crypto.SHA512:
			hashAlg = ddbcrypto.HashSHA512
		}
	}

	req := &ddbcrypto.SignRequest{
		KeyID:   s.keyID,
		Data:    digest,
		HashAlg: hashAlg,
	}

	resp, err := s.client.Security().Crypto().Sign(ctx, req)
	if err != nil {
		return nil, &WrappedError{Msg: "quicbaas sign failed", Err: err}
	}

	return resp.Signature, nil
}

// =============================================================================
// Algorithm conversion helpers for QuicBaaS
// =============================================================================

// dnssecAlgorithmToQuicBaaSAlgorithm maps a DNSSEC algorithm to QuicBaaS KMS algorithm.
func dnssecAlgorithmToQuicBaaSAlgorithm(algorithm uint8) (kms.KeyAlgorithm, error) {
	switch algorithm {
	case dns.RSASHA256, dns.RSASHA512:
		return kms.AlgorithmRSA2048, nil
	case dns.ECDSAP256SHA256:
		return kms.AlgorithmECDSAP256, nil
	case dns.ECDSAP384SHA384:
		return kms.AlgorithmECDSAP384, nil
	case dns.ED25519:
		return kms.AlgorithmED25519, nil
	default:
		return 0, &SentinelCauseError{Sentinel: ErrUnsupportedAlgorithm, Cause: &MessageError{Msg: fmt.Sprintf("algorithm %d (%s)", algorithm, dns.AlgorithmToString[algorithm])}}
	}
}

// quicbaasAlgorithmToString returns the string representation of a QuicBaaS algorithm.
func quicbaasAlgorithmToString(algorithm kms.KeyAlgorithm) string {
	switch algorithm {
	case kms.AlgorithmRSA2048:
		return "RSA2048"
	case kms.AlgorithmRSA4096:
		return "RSA4096"
	case kms.AlgorithmECDSAP256:
		return "ECDSA-P256"
	case kms.AlgorithmECDSAP384:
		return "ECDSA-P384"
	case kms.AlgorithmED25519:
		return "ED25519"
	default:
		return "UNKNOWN"
	}
}

// =============================================================================
// Public key generation and encoding helpers
// =============================================================================

// generateLocalPublicKey generates a local key pair and returns the public key.
// This is a temporary solution for testing and development.
// In production, the QuicBaaS KMS SDK should be extended to return the public key.
// encodePublicKeyToPEM encodes a public key to PEM format.
func encodePublicKeyToPEM(pubKey crypto.PublicKey) (string, error) {
	pubKeyBytes, err := x509.MarshalPKIXPublicKey(pubKey)
	if err != nil {
		return "", &WrappedError{Msg: "failed to marshal public key", Err: err}
	}

	block := &pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubKeyBytes,
	}

	return string(pem.EncodeToMemory(block)), nil
}

// =============================================================================
// Interface compliance verification
// =============================================================================

// Ensure QuicBaaSKMSKeyStore implements DNSSECKeyStore
var _ DNSSECKeyStore = (*QuicBaaSKMSKeyStore)(nil)
