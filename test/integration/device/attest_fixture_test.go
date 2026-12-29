//go:build integration

package device

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/vm"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers/surface"
)

// newAttestationKey generates an RSA key that stands in for a device's
// attestation key.
func newAttestationKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate attestation key: %v", err)
	}
	return key
}

// attestationKeyPublicArea returns the hex TPMT_PUBLIC of a restricted RSA
// signing key, the form a device record keeps in attest_pub.
func attestationKeyPublicArea(pub *rsa.PublicKey) string {
	area := tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgRSA,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM:            true,
			FixedParent:         true,
			SensitiveDataOrigin: true,
			UserWithAuth:        true,
			Restricted:          true,
			SignEncrypt:         true,
		},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, &tpm2.TPMSRSAParms{
			Scheme: tpm2.TPMTRSAScheme{
				Scheme: tpm2.TPMAlgRSASSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgRSASSA, &tpm2.TPMSSigSchemeRSASSA{
					HashAlg: tpm2.TPMAlgSHA256,
				}),
			},
			KeyBits: 2048,
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{Buffer: pub.N.Bytes()}),
	}
	return hex.EncodeToString(tpm2.Marshal(area))
}

// signedQuoteEvidence returns evidence whose quote is a well-formed
// TPMS_ATTEST over the nonce and one PCR value, signed by key. With the
// device's own key every check of the quote itself passes, so a refusal of
// the same evidence signed by another key is a refusal of the signature.
func signedQuoteEvidence(t *testing.T, key *rsa.PrivateKey, nonce []byte) []byte {
	t.Helper()
	pcr := make([]byte, sha256.Size)
	pcrDigest := sha256.Sum256(pcr)
	quote := tpm2.Marshal(tpm2.TPMSAttest{
		Magic:           tpm2.TPMGeneratedValue,
		Type:            tpm2.TPMSTAttestQuote,
		QualifiedSigner: tpm2.TPM2BName{Buffer: []byte("test-ak")},
		ExtraData:       tpm2.TPM2BData{Buffer: nonce},
		Attested: tpm2.NewTPMUAttest(tpm2.TPMSTAttestQuote, &tpm2.TPMSQuoteInfo{
			PCRSelect: tpm2.TPMLPCRSelection{
				PCRSelections: []tpm2.TPMSPCRSelection{{
					Hash:      tpm2.TPMAlgSHA256,
					PCRSelect: tpm2.PCClientCompatible.PCRs(0),
				}},
			},
			PCRDigest: tpm2.TPM2BDigest{Buffer: pcrDigest[:]},
		}),
	})
	quoteDigest := sha256.Sum256(quote)
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, quoteDigest[:])
	if err != nil {
		t.Fatalf("sign quote: %v", err)
	}
	raw, err := json.Marshal(vm.QuoteEvidence{
		Quote:     quote,
		Signature: signature,
		Nonce:     nonce,
		PCRs:      map[int][]byte{0: pcr},
	})
	if err != nil {
		t.Fatalf("marshal quote evidence: %v", err)
	}
	return raw
}

// attestFixtureSerialPrefix returns the serial prefix of the attestation
// fixture's devices for one test. It is unique to the test and lies outside
// the TEST- prefix that the suite's shared profiles match.
func attestFixtureSerialPrefix(testID string) string {
	return "ATTEST-FIXTURE-" + testID + "-"
}

// createAttestFixtureProfile creates the profile that holds the PCR baseline
// of the fixture's device and deletes it when the test ends. The first
// genuine quote of a device seeds the baseline of the profile the platform
// resolves for it, so the fixture's synthetic PCR values must land on a
// profile no other device uses. It fails the test unless the platform
// resolves the serial and model to this profile.
func createAttestFixtureProfile(t *testing.T, ctx context.Context, adapter DeviceCommands, tenantID, testID, serial, model string) {
	t.Helper()
	created, err := adapter.CreateProfile(ctx, CreateProfileOptions{
		TenantID:     tenantID,
		Name:         GenerateTestProfileName(testID + "-attest-fixture"),
		Model:        model,
		Role:         entities.DeviceRoleServer,
		SerialPrefix: attestFixtureSerialPrefix(testID),
	})
	if err != nil {
		surface.RequireImplemented(t, err)
		t.Fatalf("%s CreateProfile: %v", adapter.Name(), err)
	}
	if created.Profile == nil || created.Profile.ID == 0 {
		t.Fatalf("%s CreateProfile returned no profile ID: %+v", adapter.Name(), created)
	}
	profileID := created.Profile.ID
	t.Cleanup(func() {
		// The baseline must go even when the test's context has ended.
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		deleted, err := adapter.DeleteProfile(cleanupCtx, DeleteProfileOptions{
			TenantID:  tenantID,
			ProfileID: fmt.Sprintf("%d", profileID),
		})
		if err != nil {
			t.Errorf("%s DeleteProfile(%d) of the attestation fixture: %v", adapter.Name(), profileID, err)
			return
		}
		if !deleted.Success {
			t.Errorf("%s DeleteProfile(%d) of the attestation fixture did not return success", adapter.Name(), profileID)
		}
	})

	matched, err := adapter.FindMatchingProfile(ctx, FindMatchingProfileOptions{
		TenantID: tenantID,
		Serial:   serial,
		Model:    model,
	})
	if err != nil {
		surface.RequireImplemented(t, err)
		t.Fatalf("%s FindMatchingProfile: %v", adapter.Name(), err)
	}
	if matched.Profile == nil || matched.Profile.ID != profileID {
		t.Fatalf("%s must resolve serial %s to the fixture's own profile %d, got %+v", adapter.Name(), serial, profileID, matched.Profile)
	}
}

// registerDeviceWithTrustedKey registers a device that holds key as its
// attestation key and has the platform CA certify it, so a quote from the
// device is judged by its signature. The device has a profile of its own,
// deleted when the test ends. It returns the device ID.
func registerDeviceWithTrustedKey(t *testing.T, ctx context.Context, adapter DeviceCommands, tenantID, testID string, key *rsa.PrivateKey) string {
	t.Helper()
	serial := attestFixtureSerialPrefix(testID) + "signed"
	model := "test-model-signed-" + testID
	createAttestFixtureProfile(t, ctx, adapter, tenantID, testID, serial, model)

	registerResult, err := adapter.RegisterDevice(ctx, RegisterDeviceOptions{
		TenantID:  tenantID,
		Serial:    serial,
		Model:     model,
		AttestPub: attestationKeyPublicArea(&key.PublicKey),
	})
	if err != nil {
		surface.RequireImplemented(t, err)
		t.Fatalf("%s RegisterDevice: %v", adapter.Name(), err)
	}
	deviceID := fmt.Sprintf("%d", registerResult.Device.ID)

	recorded, err := adapter.RecordAttestCert(ctx, RecordAttestCertOptions{
		TenantID: tenantID,
		DeviceID: deviceID,
		Reissue:  true,
	})
	if err != nil {
		surface.RequireImplemented(t, err)
		t.Fatalf("%s RecordAttestCert: %v", adapter.Name(), err)
	}
	if recorded.DeviceID != deviceID || !recorded.Reissued || recorded.AttestCert == "" {
		t.Fatalf("%s RecordAttestCert(reissue) must issue a certificate for device %s, got %+v", adapter.Name(), deviceID, recorded)
	}
	return deviceID
}

// requireRefusedVerdict fails unless the platform evaluated the evidence and
// refused it for the given reason. An error is not a verdict, whatever its
// cause, and fails the test on every transport.
func requireRefusedVerdict(t *testing.T, adapter DeviceCommands, result *AttestDeviceResult, err error, reason string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s AttestDevice must answer a forged quote with a verdict, got error: %v", adapter.Name(), err)
	}
	if result == nil {
		t.Fatalf("%s AttestDevice returned neither a verdict nor an error", adapter.Name())
	}
	if result.Verified {
		t.Fatalf("%s reported verified=true for a forged quote: %+v", adapter.Name(), result)
	}
	if result.SignatureValid {
		t.Errorf("%s reported signature_valid=true for a forged quote: %+v", adapter.Name(), result)
	}
	if result.AttestationStatus != "failed" {
		t.Errorf("%s reported status %q for a forged quote, want failed", adapter.Name(), result.AttestationStatus)
	}
	if !strings.Contains(result.Message, reason) {
		t.Errorf("%s refused a forged quote without the reason %q: %q", adapter.Name(), reason, result.Message)
	}
}

// TestAttestFixtureQuote checks the fixture without a platform: the public
// area is one the platform certifies, and only the key that signed a quote
// verifies it.
func TestAttestFixtureQuote(t *testing.T) {
	key, other := newAttestationKey(t), newAttestationKey(t)

	raw, err := hex.DecodeString(attestationKeyPublicArea(&key.PublicKey))
	if err != nil {
		t.Fatalf("decode public area: %v", err)
	}
	area, err := vm.ParseAKPublicArea(raw)
	if err != nil {
		t.Fatalf("ParseAKPublicArea: %v", err)
	}
	if err := area.VerifyRestrictedSigningKey(); err != nil {
		t.Fatalf("VerifyRestrictedSigningKey: %v", err)
	}
	if !key.PublicKey.Equal(area.PublicKey) {
		t.Fatal("the public area holds another key")
	}

	nonce := []byte("fixture-nonce-16")
	var evidence vm.QuoteEvidence
	if err := json.Unmarshal(signedQuoteEvidence(t, key, nonce), &evidence); err != nil {
		t.Fatalf("decode evidence: %v", err)
	}
	attest, err := tpm2.Unmarshal[tpm2.TPMSAttest](evidence.Quote)
	if err != nil {
		t.Fatalf("the quote is not a TPMS_ATTEST: %v", err)
	}
	if string(attest.ExtraData.Buffer) != string(nonce) {
		t.Fatalf("quote nonce = %q, want %q", attest.ExtraData.Buffer, nonce)
	}
	digest := sha256.Sum256(evidence.Quote)
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], evidence.Signature); err != nil {
		t.Fatalf("the signing key does not verify the quote: %v", err)
	}
	if err := rsa.VerifyPKCS1v15(&other.PublicKey, crypto.SHA256, digest[:], evidence.Signature); err == nil {
		t.Fatal("another key verifies the quote")
	}
}

// profileStore answers the calls the attestation fixture makes from memory,
// resolving a device to the first profile that matches, as the platform does.
type profileStore struct {
	DeviceCommands
	profiles   []*entities.DeviceProfile
	registered RegisterDeviceOptions
}

func (p *profileStore) Name() string { return "memory" }

func (p *profileStore) CreateProfile(_ context.Context, opts CreateProfileOptions) (*CreateProfileResult, error) {
	profile := &entities.DeviceProfile{
		ID:         uint64(len(p.profiles) + 1),
		Name:       opts.Name,
		MatchRules: &entities.ProfileMatchRules{SerialPrefix: opts.SerialPrefix},
	}
	p.profiles = append(p.profiles, profile)
	return &CreateProfileResult{Profile: profile}, nil
}

func (p *profileStore) FindMatchingProfile(_ context.Context, opts FindMatchingProfileOptions) (*FindMatchingProfileResult, error) {
	for _, profile := range p.profiles {
		if profile.MatchRules.Matches(opts.MACAddress, opts.Serial, opts.Model) {
			return &FindMatchingProfileResult{Profile: profile}, nil
		}
	}
	return &FindMatchingProfileResult{}, nil
}

func (p *profileStore) DeleteProfile(ctx context.Context, opts DeleteProfileOptions) (*DeleteProfileResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	before := len(p.profiles)
	p.profiles = slices.DeleteFunc(p.profiles, func(profile *entities.DeviceProfile) bool {
		return fmt.Sprintf("%d", profile.ID) == opts.ProfileID
	})
	return &DeleteProfileResult{Success: len(p.profiles) < before}, nil
}

func (p *profileStore) RegisterDevice(_ context.Context, opts RegisterDeviceOptions) (*RegisterDeviceResult, error) {
	p.registered = opts
	return &RegisterDeviceResult{Device: &entities.Device{ID: 7, Serial: opts.Serial, Model: opts.Model}}, nil
}

func (p *profileStore) RecordAttestCert(_ context.Context, opts RecordAttestCertOptions) (*RecordAttestCertResult, error) {
	return &RecordAttestCertResult{DeviceID: opts.DeviceID, Reissued: opts.Reissue, AttestCert: "pem"}, nil
}

// TestAttestFixtureProfile checks, without a platform, that the fixture's
// device resolves to a profile of its own although the suite's shared TEST-
// profile comes first, and that only the shared profile is left afterwards,
// even when the test's context ended early.
func TestAttestFixtureProfile(t *testing.T) {
	store := &profileStore{}
	shared, err := store.CreateProfile(t.Context(), CreateProfileOptions{Name: "shared", SerialPrefix: "TEST-"})
	if err != nil {
		t.Fatalf("create the shared profile: %v", err)
	}

	t.Run("Resolve", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		registerDeviceWithTrustedKey(t, ctx, store, "tenant", "0a1b2c3d", newAttestationKey(t))
		matched, err := store.FindMatchingProfile(ctx, FindMatchingProfileOptions{
			Serial: store.registered.Serial,
			Model:  store.registered.Model,
		})
		if err != nil {
			t.Fatalf("FindMatchingProfile: %v", err)
		}
		if matched.Profile == nil || matched.Profile.ID == shared.Profile.ID {
			t.Fatalf("the registered device must resolve to its own profile, got %+v", matched.Profile)
		}
	})

	if len(store.profiles) != 1 || store.profiles[0].ID != shared.Profile.ID {
		t.Fatalf("the fixture must delete its own profile and no other, left %+v", store.profiles)
	}
}

// TestAttestFixtureMCPDecode checks that the MCP adapter reads the two
// attestation answers in the form the MCP server sends them: the verdict's
// state is named status, and the certificate record's device_id is a number.
func TestAttestFixtureMCPDecode(t *testing.T) {
	verdict, err := decodeMCPAttestResult([]byte(`{"device_id":"7","verified":false,"nonce_valid":true,"status":"failed","message":"refused"}`))
	if err != nil {
		t.Fatalf("decodeMCPAttestResult: %v", err)
	}
	if verdict.DeviceID != "7" || !verdict.NonceValid || verdict.AttestationStatus != "failed" || verdict.Message != "refused" {
		t.Fatalf("decodeMCPAttestResult = %+v", verdict)
	}

	record, err := decodeMCPRecordAttestCertResult([]byte(`{"status":{"success":true},"device_id":7,"reissued":true,"attest_cert":"pem"}`))
	if err != nil {
		t.Fatalf("decodeMCPRecordAttestCertResult: %v", err)
	}
	if record.DeviceID != "7" || !record.Reissued || record.AttestCert != "pem" {
		t.Fatalf("decodeMCPRecordAttestCertResult = %+v", record)
	}
}
