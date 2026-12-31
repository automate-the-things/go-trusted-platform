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

package initrd

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/fido2"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/luks"
	"github.com/stretchr/testify/mock"
)

// MockTPM is a mock implementation of TrustedPlatformModule
type MockTPM struct {
	mock.Mock
}

func (m *MockTPM) EKAttributes() (*xkmssdk.KeyAttributes, error) {
	args := m.Called()
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*xkmssdk.KeyAttributes), args.Error(1)
}

func (m *MockTPM) SSRKAttributes() (*xkmssdk.KeyAttributes, error) {
	args := m.Called()
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*xkmssdk.KeyAttributes), args.Error(1)
}

func (m *MockTPM) Install(soPIN xkmssdk.Password) error {
	args := m.Called(soPIN)
	return args.Error(0)
}

func (m *MockTPM) Seal(keyAttrs *xkmssdk.KeyAttributes, keyBackend xkmssdk.TPMKeyBackend, overwrite bool) (interface{}, error) {
	args := m.Called(keyAttrs, keyBackend, overwrite)
	return args.Get(0), args.Error(1)
}

func (m *MockTPM) Unseal(keyAttrs *xkmssdk.KeyAttributes, keyBackend xkmssdk.TPMKeyBackend) ([]byte, error) {
	args := m.Called(keyAttrs, keyBackend)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).([]byte), args.Error(1)
}

func (m *MockTPM) Close() error {
	args := m.Called()
	return args.Error(0)
}

// MockLUKSHandler is a mock implementation of LUKS Handler
type MockLUKSHandler struct {
	mock.Mock
}

func (m *MockLUKSHandler) IsLUKS(ctx context.Context, devicePath string) (bool, error) {
	args := m.Called(ctx, devicePath)
	return args.Bool(0), args.Error(1)
}

func (m *MockLUKSHandler) Format(ctx context.Context, devicePath string, password []byte, opts *luks.FormatOptions) error {
	args := m.Called(ctx, devicePath, password, opts)
	return args.Error(0)
}

func (m *MockLUKSHandler) AddKey(ctx context.Context, devicePath string, existingPassword, newPassword []byte, opts *luks.AddKeyOptions) error {
	args := m.Called(ctx, devicePath, existingPassword, newPassword, opts)
	return args.Error(0)
}

func (m *MockLUKSHandler) Open(ctx context.Context, devicePath, mappingName string, password []byte, opts *luks.OpenOptions) error {
	args := m.Called(ctx, devicePath, mappingName, password, opts)
	return args.Error(0)
}

func (m *MockLUKSHandler) IsOpen(ctx context.Context, mappingName string) bool {
	args := m.Called(ctx, mappingName)
	return args.Bool(0)
}

func (m *MockLUKSHandler) Close(ctx context.Context, mappingName string) error {
	args := m.Called(ctx, mappingName)
	return args.Error(0)
}

func (m *MockLUKSHandler) Status(ctx context.Context, devicePath string) (*luks.VolumeStatus, error) {
	args := m.Called(ctx, devicePath)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*luks.VolumeStatus), args.Error(1)
}

func (m *MockLUKSHandler) Version(ctx context.Context, devicePath string) (luks.LUKSVersion, error) {
	args := m.Called(ctx, devicePath)
	return args.Get(0).(luks.LUKSVersion), args.Error(1)
}

func (m *MockLUKSHandler) RemoveKey(ctx context.Context, devicePath string, slot int) error {
	args := m.Called(ctx, devicePath, slot)
	return args.Error(0)
}

func (m *MockLUKSHandler) KillSlot(ctx context.Context, devicePath string, slot int) error {
	args := m.Called(ctx, devicePath, slot)
	return args.Error(0)
}

func (m *MockLUKSHandler) ChangeKey(ctx context.Context, devicePath string, slot int, oldPassword, newPassword []byte) error {
	args := m.Called(ctx, devicePath, slot, oldPassword, newPassword)
	return args.Error(0)
}

func (m *MockLUKSHandler) UUID(ctx context.Context, devicePath string) (string, error) {
	args := m.Called(ctx, devicePath)
	return args.String(0), args.Error(1)
}

func (m *MockLUKSHandler) DumpHeader(ctx context.Context, devicePath string) (map[string]interface{}, error) {
	args := m.Called(ctx, devicePath)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(map[string]interface{}), args.Error(1)
}

func (m *MockLUKSHandler) TestKey(ctx context.Context, devicePath string, password []byte, slot *int) error {
	args := m.Called(ctx, devicePath, password, slot)
	return args.Error(0)
}

func (m *MockLUKSHandler) Resize(ctx context.Context, mappingName string, newSize *uint64) error {
	args := m.Called(ctx, mappingName, newSize)
	return args.Error(0)
}

func (m *MockLUKSHandler) Suspend(ctx context.Context, mappingName string) error {
	args := m.Called(ctx, mappingName)
	return args.Error(0)
}

func (m *MockLUKSHandler) Resume(ctx context.Context, mappingName string, password []byte) error {
	args := m.Called(ctx, mappingName, password)
	return args.Error(0)
}

// MockKeyBackend is a mock implementation of KeyBackend
type MockKeyBackend struct {
	mock.Mock
}

func (m *MockKeyBackend) Close() error {
	args := m.Called()
	return args.Error(0)
}

// createTestPlatform creates a minimal test platform for unit testing
// TPM is nil since we don't need full TPM operations for most unit tests
func createTestPlatform() *Platform {
	mockLUKS := &MockLUKSHandler{}

	return &Platform{
		TPM:  nil, // TPM operations require full implementation
		LUKS: mockLUKS,
		Config: &Config{
			RootDevice:      "/dev/sda2",
			XKMSPath:        "/var/lib/test/xkms",
			PCRBanks:        []string{"sha256"},
			PCRSelection:    []uint{0, 1, 2, 3, 7},
			UnlockTimeout:   30,
			FallbackMethods: []luks.UnlockMethod{luks.UnlockTPMPCR, luks.UnlockPassword},
		},
	}
}

// cov964aError is the typed error the fakes inject.
type cov964aError struct {
	op string
}

func (e *cov964aError) Error() string { return "cov964a: " + e.op + " failed" }

// cov964aSealMismatchError is returned by the fake Unseal when the blobs it
// is handed are not the ones its Seal produced.
type cov964aSealMismatchError struct{}

func (e *cov964aSealMismatchError) Error() string { return "cov964a: sealed blobs do not match" }

var (
	cov964aPubBlob  = []byte("cov964a-tpm-public")
	cov964aPrivBlob = []byte("cov964a-tpm-private")
)

// cov964aTPM fakes the TPM methods the initrd strategies call. Any other
// method panics on the nil embedded interface.
type cov964aTPM struct {
	xkmssdk.TrustedPlatformModule

	cfg *xkmssdk.TPMConfig

	attrsErr   error
	sealErr    error
	unsealErr  error
	installErr error
	closeErr   error

	attrsHandle  xkmssdk.TPMHandle
	sealOpts     *xkmssdk.SealOptions
	unsealOpts   *xkmssdk.UnsealOptions
	sealed       *xkmssdk.SealedData
	sealedKey    []byte
	installCalls int
	closeCalls   int
}

func (f *cov964aTPM) Config() *xkmssdk.TPMConfig { return f.cfg }

func (f *cov964aTPM) KeyAttributes(handle xkmssdk.TPMHandle) (*xkmssdk.KeyAttributes, error) {
	f.attrsHandle = handle
	if f.attrsErr != nil {
		return nil, f.attrsErr
	}
	return &xkmssdk.KeyAttributes{CN: "platform-srk", TPMPolicy: xkmssdk.TPMPolicyPlatform}, nil
}

func (f *cov964aTPM) Seal(_ context.Context, data []byte, opts *xkmssdk.SealOptions) (*xkmssdk.SealedData, error) {
	f.sealOpts = opts
	if f.sealErr != nil {
		return nil, f.sealErr
	}
	f.sealedKey = append([]byte(nil), data...)
	f.sealed = &xkmssdk.SealedData{
		Backend:    xkmssdk.BackendTypeTPM2,
		TPMPublic:  cov964aPubBlob,
		TPMPrivate: cov964aPrivBlob,
	}
	return f.sealed, nil
}

func (f *cov964aTPM) Unseal(_ context.Context, sealed *xkmssdk.SealedData, opts *xkmssdk.UnsealOptions) ([]byte, error) {
	f.unsealOpts = opts
	if f.unsealErr != nil {
		return nil, f.unsealErr
	}
	if f.sealed == nil ||
		!bytes.Equal(sealed.TPMPublic, f.sealed.TPMPublic) ||
		!bytes.Equal(sealed.TPMPrivate, f.sealed.TPMPrivate) {
		return nil, &cov964aSealMismatchError{}
	}
	return f.sealedKey, nil
}

func (f *cov964aTPM) Install(_ xkmssdk.Password, _ *xkmssdk.InstallOptions) error {
	f.installCalls++
	return f.installErr
}

func (f *cov964aTPM) Close() error {
	f.closeCalls++
	return f.closeErr
}

// cov964aFIDO2 fakes the FIDO2 handler methods the initrd strategy calls.
type cov964aFIDO2 struct {
	fido2.Handler

	enrollErr error
	unlockErr error
	closeErr  error

	credentialID []byte
	key          []byte

	enrollConfig  *fido2.EnrollmentConfig
	unlockConfigs []*fido2.AuthenticationConfig
	issued        [][]byte // every key UnlockWithKey returned
	closeCalls    int
}

func (f *cov964aFIDO2) EnrollKey(config *fido2.EnrollmentConfig) (*fido2.EnrollmentResult, error) {
	f.enrollConfig = config
	if f.enrollErr != nil {
		return nil, f.enrollErr
	}
	return &fido2.EnrollmentResult{CredentialID: f.credentialID}, nil
}

func (f *cov964aFIDO2) UnlockWithKey(config *fido2.AuthenticationConfig) ([]byte, error) {
	f.unlockConfigs = append(f.unlockConfigs, config)
	if f.unlockErr != nil {
		return nil, f.unlockErr
	}
	// Hand out a fresh copy, as a real authenticator does, and keep it so a
	// test can check the caller zeroised it.
	key := bytes.Clone(f.key)
	f.issued = append(f.issued, key)
	return key, nil
}

func (f *cov964aFIDO2) Close() error {
	f.closeCalls++
	return f.closeErr
}

// cov964aBackend stands in for the TPM key backend. The strategies only pass
// it through to Seal and Unseal, so the tests compare its identity.
// MockKeyBackend does not satisfy xkmssdk.TPMKeyBackend.
type cov964aBackend struct {
	xkmssdk.TPMKeyBackend
}

// cov964aPlatform builds a test platform whose paths all live under
// t.TempDir(). A nil tpm or fido leaves that handler unset.
func cov964aPlatform(t *testing.T, tpm *cov964aTPM, fido *cov964aFIDO2) (*Platform, *MockLUKSHandler) {
	t.Helper()
	p := createTestPlatform()
	p.Config.XKMSPath = filepath.Join(t.TempDir(), "xkms")
	p.Config.RootDevice = filepath.Join(t.TempDir(), "root.img")
	if tpm != nil {
		p.TPM = tpm
	}
	if fido != nil {
		p.FIDO2 = fido
	}
	p.Backend = &cov964aBackend{}
	return p, p.LUKS.(*MockLUKSHandler)
}

func cov964aManager(p *Platform) *initrdManager {
	logger := logging.DefaultLogger()
	return &initrdManager{platform: p, chain: NewStrategyChain(logger), logger: logger}
}

func cov964aVolume(p *Platform, slots ...luks.KeySlot) *luks.VolumeConfig {
	return &luks.VolumeConfig{
		DevicePath:    p.Config.RootDevice,
		MappingName:   "cov964a-root",
		AllowDiscards: true,
		Timeout:       7,
		KeySlots:      slots,
	}
}

func cov964aWrite(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// cov964aRegularFile returns a path to an existing regular file, so any
// path beneath it cannot be created.
func cov964aRegularFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "regular-file")
	cov964aWrite(t, path, []byte("not a directory"))
	return path
}

func cov964aWantErr(t *testing.T, err error, msg string, cause error) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error containing %q, got nil", msg)
	}
	if !strings.Contains(err.Error(), msg) {
		t.Errorf("error %q does not contain %q", err.Error(), msg)
	}
	if cause != nil && !errors.Is(err, cause) {
		t.Errorf("error %q does not wrap %v", err.Error(), cause)
	}
}

// cov964bError is the typed error the slice-b fakes inject.
type cov964bError string

func (e cov964bError) Error() string { return string(e) }

const (
	cov964bErrKeyAttrs     cov964bError = "cov964b: key attributes failed"
	cov964bErrSeal         cov964bError = "cov964b: seal failed"
	cov964bErrUnseal       cov964bError = "cov964b: unseal failed"
	cov964bErrSealMismatch cov964bError = "cov964b: sealed blobs do not match"
	cov964bErrRandom       cov964bError = "cov964b: random failed"
	cov964bErrExtended     cov964bError = "cov964b: pcr state unreadable"
	cov964bErrPolicy       cov964bError = "cov964b: platform policy failed"
	cov964bErrInfo         cov964bError = "cov964b: info failed"
	cov964bErrProps        cov964bError = "cov964b: fixed properties failed"
	cov964bErrEK           cov964bError = "cov964b: ek unavailable"
	cov964bErrSSRK         cov964bError = "cov964b: ssrk unavailable"
	cov964bErrReadPCRs     cov964bError = "cov964b: read pcrs failed"
	cov964bErrOpen         cov964bError = "cov964b: luks open failed"
	cov964bErrAddKey       cov964bError = "cov964b: luks add key failed"
)

// cov964bTPM fakes the TPM methods slice b reaches. Every other method
// panics on the nil embedded interface, which flags a test that strayed
// outside the slice.
type cov964bTPM struct {
	xkmssdk.TrustedPlatformModule

	config *xkmssdk.TPMConfig

	keyAttrsErr error
	sealErr     error
	unsealErr   error
	randomErr   error
	extendedErr error
	policyErr   error
	infoErr     error
	propsErr    error
	ekErr       error
	ssrkErr     error
	// readPCRsErrs[i] is returned by the i-th ReadPCRs call.
	readPCRsErrs []error

	extended    bool
	policyCalls int
	banks       []xkmssdk.PCRBank

	// What the fake received.
	keyAttrsHandles []xkmssdk.TPMHandle
	sealOpts        *xkmssdk.SealOptions
	unsealOpts      *xkmssdk.UnsealOptions
	unsealedData    *xkmssdk.SealedData
	readPCRsCalls   [][]uint

	// What Seal produced: Unseal releases sealedKey only for these blobs.
	sealedKey []byte
	sealed    *xkmssdk.SealedData
}

func (f *cov964bTPM) Config() *xkmssdk.TPMConfig { return f.config }

func (f *cov964bTPM) KeyAttributes(handle xkmssdk.TPMHandle) (*xkmssdk.KeyAttributes, error) {
	f.keyAttrsHandles = append(f.keyAttrsHandles, handle)
	if f.keyAttrsErr != nil {
		return nil, f.keyAttrsErr
	}
	return &xkmssdk.KeyAttributes{CN: "cov964b-srk"}, nil
}

func (f *cov964bTPM) Seal(_ context.Context, data []byte, opts *xkmssdk.SealOptions) (*xkmssdk.SealedData, error) {
	f.sealOpts = opts
	if f.sealErr != nil {
		return nil, f.sealErr
	}
	f.sealedKey = append([]byte(nil), data...)
	f.sealed = &xkmssdk.SealedData{
		Backend:    xkmssdk.BackendTypeTPM2,
		TPMPublic:  []byte("cov964b-public"),
		TPMPrivate: []byte("cov964b-private"),
	}
	return f.sealed, nil
}

func (f *cov964bTPM) Unseal(_ context.Context, sealed *xkmssdk.SealedData, opts *xkmssdk.UnsealOptions) ([]byte, error) {
	f.unsealOpts = opts
	f.unsealedData = sealed
	if f.unsealErr != nil {
		return nil, f.unsealErr
	}
	if f.sealed == nil || sealed == nil ||
		!bytes.Equal(sealed.TPMPublic, f.sealed.TPMPublic) ||
		!bytes.Equal(sealed.TPMPrivate, f.sealed.TPMPrivate) {
		return nil, cov964bErrSealMismatch
	}
	return append([]byte(nil), f.sealedKey...), nil
}

func (f *cov964bTPM) RandomBytes(n int) ([]byte, error) {
	if f.randomErr != nil {
		return nil, f.randomErr
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

func (f *cov964bTPM) IsPlatformPCRExtended() (bool, error) {
	if f.extendedErr != nil {
		return false, f.extendedErr
	}
	return f.extended, nil
}

func (f *cov964bTPM) CreatePlatformPolicy() error {
	f.policyCalls++
	if f.policyErr != nil {
		return f.policyErr
	}
	f.extended = true
	f.extendedErr = nil
	return nil
}

func (f *cov964bTPM) Info() (string, error) {
	if f.infoErr != nil {
		return "", f.infoErr
	}
	return "cov964b TPM info", nil
}

func (f *cov964bTPM) FixedProperties() (*xkmssdk.PropertiesFixed, error) {
	if f.propsErr != nil {
		return nil, f.propsErr
	}
	return &xkmssdk.PropertiesFixed{Manufacturer: "cov964b-mfr", Model: "cov964b-model", FwMajor: 1, FwMinor: 2}, nil
}

func (f *cov964bTPM) EKAttributes() (*xkmssdk.KeyAttributes, error) {
	if f.ekErr != nil {
		return nil, f.ekErr
	}
	return &xkmssdk.KeyAttributes{CN: "cov964b-ek", TPMAttributes: &xkmssdk.TPMAttributes{}}, nil
}

func (f *cov964bTPM) SSRKAttributes() (*xkmssdk.KeyAttributes, error) {
	if f.ssrkErr != nil {
		return nil, f.ssrkErr
	}
	return &xkmssdk.KeyAttributes{CN: "cov964b-ssrk", TPMAttributes: &xkmssdk.TPMAttributes{}}, nil
}

func (f *cov964bTPM) ReadPCRs(selection []uint) ([]xkmssdk.PCRBank, error) {
	call := len(f.readPCRsCalls)
	f.readPCRsCalls = append(f.readPCRsCalls, selection)
	if call < len(f.readPCRsErrs) && f.readPCRsErrs[call] != nil {
		return nil, f.readPCRsErrs[call]
	}
	return f.banks, nil
}

// cov964bBackend is an opaque key backend: slice b only passes it through
// to Seal and Unseal, so any method call panics on the nil interface.
type cov964bBackend struct {
	xkmssdk.TPMKeyBackend
}

// cov964bPlatform is createTestPlatform with the given TPM and a key backend.
func cov964bPlatform(tpm xkmssdk.TrustedPlatformModule) *Platform {
	p := createTestPlatform()
	p.TPM = tpm
	p.Backend = &cov964bBackend{}
	return p
}

// cov964bManager builds the manager directly so the chain starts empty and
// records its winner under t.TempDir(), never the default marker path.
func cov964bManager(t *testing.T, tpm xkmssdk.TrustedPlatformModule) *initrdManager {
	t.Helper()
	logger := logging.DefaultLogger()
	chain := NewStrategyChain(logger)
	chain.SetMarkerPath(filepath.Join(t.TempDir(), "unlock-strategy"))
	return &initrdManager{platform: cov964bPlatform(tpm), chain: chain, logger: logger}
}

func cov964bLUKS(t *testing.T, p *Platform) *MockLUKSHandler {
	t.Helper()
	m, ok := p.LUKS.(*MockLUKSHandler)
	if !ok {
		t.Fatalf("platform LUKS is %T, want *MockLUKSHandler", p.LUKS)
	}
	return m
}

func cov964bMessage(t *testing.T, err error, want string) {
	t.Helper()
	var msgErr *MessageError
	if !errors.As(err, &msgErr) || msgErr.Msg != want {
		t.Fatalf("err = %v, want *MessageError %q", err, want)
	}
}

func cov964bWrapped(t *testing.T, err error, msg string, cause error) {
	t.Helper()
	var wrapped *WrappedError
	if !errors.As(err, &wrapped) || wrapped.Msg != msg {
		t.Fatalf("err = %v, want *WrappedError %q", err, msg)
	}
	if cause != nil && !errors.Is(err, cause) {
		t.Fatalf("err = %v, want it to wrap %v", err, cause)
	}
}
