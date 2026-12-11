package dns

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// zeroTagKeyStore is a MockKeyStore whose first zeroTags keys of each type
// have key tag 0, the key miekg/dns refuses to sign with ("dns: bad key"). A
// random key has that tag about once in 65536 keys (#3052).
type zeroTagKeyStore struct {
	*MockKeyStore
	zeroTags  int
	generated map[KeyType]int
}

func newZeroTagKeyStore(zeroTags int) *zeroTagKeyStore {
	return &zeroTagKeyStore{MockKeyStore: NewMockKeyStore(), zeroTags: zeroTags, generated: map[KeyType]int{}}
}

func (z *zeroTagKeyStore) GenerateKSK(ctx context.Context, tenantID, zoneName string, algorithm uint8) (*dns.DNSKEY, error) {
	key, err := z.MockKeyStore.GenerateKSK(ctx, tenantID, zoneName, algorithm)
	return z.maybeZeroTag(KeyTypeKSK, key, err)
}

func (z *zeroTagKeyStore) GenerateZSK(ctx context.Context, tenantID, zoneName string, algorithm uint8) (*dns.DNSKEY, error) {
	key, err := z.MockKeyStore.GenerateZSK(ctx, tenantID, zoneName, algorithm)
	return z.maybeZeroTag(KeyTypeZSK, key, err)
}

// maybeZeroTag gives key (the MockKeyStore's stored DNSKEY) a public key
// whose tag is 0 while fewer than zeroTags keys of its type were generated.
func (z *zeroTagKeyStore) maybeZeroTag(kt KeyType, key *dns.DNSKEY, err error) (*dns.DNSKEY, error) {
	if err != nil {
		return nil, err
	}
	z.generated[kt]++
	if z.generated[kt] <= z.zeroTags {
		key.PublicKey = zeroTagPublicKey(key)
	}
	return key, nil
}

// zeroTagPublicKey returns a 64-byte public key that gives key tag 0 with
// key's flags, protocol and algorithm. The RFC 4034 Appendix B tag sums the
// RDATA as 16-bit words and folds the carry: words summing to 0x1FFFF fold
// to 0x10000, tag 0.
func zeroTagPublicKey(key *dns.DNSKEY) string {
	head := int(key.Flags) + int(key.Protocol)<<8 + int(key.Algorithm)
	second := 0x10000 - head
	pub := make([]byte, 64)
	pub[0], pub[1] = 0xFF, 0xFF
	pub[2], pub[3] = byte(second>>8), byte(second)
	return base64.StdEncoding.EncodeToString(pub)
}

func TestZeroTagPublicKey_GivesKeyTagZero(t *testing.T) {
	for _, flags := range []uint16{256, 257} {
		key := &dns.DNSKEY{Flags: flags, Protocol: 3, Algorithm: dns.ECDSAP256SHA256}
		key.PublicKey = zeroTagPublicKey(key)
		assert.Zero(t, key.KeyTag(), "flags %d", flags)
	}
}

func TestGenerateKeys_ReplacesAKeyWithKeyTagZero(t *testing.T) {
	svc, _ := createTestDNSSECServiceWithMock(t)
	store := newZeroTagKeyStore(2)
	svc.keyStore = store

	ksk, zsk, err := svc.GenerateKeys("tenant-1", "example.com.")
	require.NoError(t, err)

	assert.NotZero(t, ksk.KeyTag())
	assert.NotZero(t, zsk.KeyTag())
	assert.Equal(t, 3, store.generated[KeyTypeKSK], "two tag-0 KSKs, then a usable one")
	assert.Equal(t, 3, store.generated[KeyTypeZSK], "two tag-0 ZSKs, then a usable one")

	stored, err := store.GetDNSKEY(context.Background(), "tenant-1", "example.com.", KeyTypeZSK)
	require.NoError(t, err)
	assert.Equal(t, zsk.KeyTag(), stored.KeyTag(), "the store keeps the usable ZSK")
}

func TestGenerateKeys_EveryKeyTagZero_Errors(t *testing.T) {
	svc, _ := createTestDNSSECServiceWithMock(t)
	store := newZeroTagKeyStore(maxKeyTagAttempts)
	svc.keyStore = store

	_, _, err := svc.GenerateKeys("tenant-1", "example.com.")
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrKeyTagZero), "got %v", err)
	assert.Equal(t, maxKeyTagAttempts, store.generated[KeyTypeKSK])
	assert.False(t, store.KeyExists(context.Background(), "tenant-1", "example.com.", KeyTypeKSK),
		"no tag-0 key is left in the store")
}

// The #3052 failure: a registration into a DNSSEC zone whose first ZSK had key
// tag 0 failed with "failed to sign RRset type SOA: signing failed: dns: bad key".
func TestService_Register_SignsZoneWhenFirstZSKHasKeyTagZero(t *testing.T) {
	svc, mockDAO, zoneID := newRegisterIntoExistingZoneService(t)
	dnssecSvc, _ := createTestDNSSECServiceWithMock(t)
	dnssecSvc.keyStore = newZeroTagKeyStore(1)
	svc.dnssecSvc = dnssecSvc

	_, err := svc.Register(context.Background(), "newhost.example.com", "5.6.7.8")
	require.NoError(t, err)

	saved, err := mockDAO.Get(context.Background(), zoneID)
	require.NoError(t, err)
	coversNewHost := false
	for _, sig := range saved.RecordSet.RRSIGRecords {
		assert.NotZero(t, sig.KeyTag)
		if sig.TypeCovered == "A" && strings.Contains(sig.Name, "newhost") {
			coversNewHost = true
		}
	}
	assert.True(t, coversNewHost, "an RRSIG must cover the registered host's A RRset")
}
