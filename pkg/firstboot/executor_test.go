package firstboot

import (
	"context"
	"errors"
	"strings"
	"testing"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
)

func TestTPMTypeString(t *testing.T) {
	tests := []struct {
		name     string
		tpmType  TPMType
		expected string
	}{
		{"HardwareTPM", HardwareTPM, "hardware"},
		{"SoftwareTPM", SoftwareTPM, "software"},
		{"Unknown", TPMType(99), "unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.tpmType.String()
			if result != tt.expected {
				t.Errorf("expected %q, got %q", tt.expected, result)
			}
		})
	}
}

func TestUnmarshalTPMConfig_ValidYAML(t *testing.T) {
	yamlData := []byte(`
tpm:
  device: /dev/tpmrm0
  platform-pcr: 23
  platform-pcr-bank: sha256
  ssrk:
    handle: 0x81000001
`)
	cfg, err := unmarshalTPMConfig(yamlData)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg == nil {
		t.Fatal("expected non-nil config")
	}
	if cfg.PlatformPCR != 23 {
		t.Errorf("expected PlatformPCR 23, got %d", cfg.PlatformPCR)
	}
	if cfg.PlatformPCRBank != "sha256" {
		t.Errorf("expected PlatformPCRBank sha256, got %s", cfg.PlatformPCRBank)
	}
}

func TestUnmarshalTPMConfig_NilTPMSection(t *testing.T) {
	yamlData := []byte(`
other:
  key: value
`)
	cfg, err := unmarshalTPMConfig(yamlData)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg != nil {
		t.Errorf("expected nil config when tpm section is missing, got %+v", cfg)
	}
}

func TestUnmarshalTPMConfig_InvalidYAML(t *testing.T) {
	yamlData := []byte(`
tpm: [invalid yaml structure
`)
	_, err := unmarshalTPMConfig(yamlData)
	if err == nil {
		t.Error("expected error for invalid YAML")
	}
}

func TestUnmarshalTPMConfig_KeystoreFallback(t *testing.T) {
	// When platform-srk is not set but keystore is provided,
	// it should use keystore as PlatformSRK
	yamlData := []byte(`
tpm:
  device: /dev/tpmrm0
  platform-pcr: 23
  platform-pcr-bank: sha256
  keystore:
    srk-handle: 0x81000002
    platform-policy: true
`)
	cfg, err := unmarshalTPMConfig(yamlData)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg == nil {
		t.Fatal("expected non-nil config")
	}
	if cfg.PlatformSRK == nil {
		t.Fatal("expected PlatformSRK to be set from keystore fallback")
	}
	if !cfg.PlatformSRK.PlatformPolicy {
		t.Error("expected PlatformPolicy to be true")
	}
}

func TestUnmarshalTPMConfig_EmptyYAML(t *testing.T) {
	yamlData := []byte(``)
	cfg, err := unmarshalTPMConfig(yamlData)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg != nil {
		t.Errorf("expected nil config for empty YAML, got %+v", cfg)
	}
}

func TestNewTPMDetector(t *testing.T) {
	detector := NewTPMDetector(nil)
	if detector == nil {
		t.Fatal("expected non-nil detector")
	}
}

func TestNewTPMDetectorWithLogger(t *testing.T) {
	logger := testLogger()
	detector := NewTPMDetector(logger)
	if detector == nil {
		t.Fatal("expected non-nil detector")
	}
	if detector.logger != logger {
		t.Error("expected logger to be set")
	}
}

// errFakeTPM is the failure the fake TPM returns when a test arms it.
var errFakeTPM = errors.New("fake tpm failure")

// fakeTPM implements the methods of the SDK TrustedPlatformModule that the
// firstboot seal paths call. The embedded interface is nil, so a call to any
// other method panics and shows the test reached code it did not expect.
type fakeTPM struct {
	xkmssdk.TrustedPlatformModule

	cfg *xkmssdk.TPMConfig

	keyAttrsErr error
	sealErr     error
	readPCRsErr error
	closeErr    error
	resetErr    error

	keyAttrsHandles []xkmssdk.TPMHandle
	sealOpts        *xkmssdk.SealOptions
	sealedKey       []byte
	resetCalls      int
	resetClearCalls int
}

func (f *fakeTPM) Config() *xkmssdk.TPMConfig { return f.cfg }

func (f *fakeTPM) KeyAttributes(handle xkmssdk.TPMHandle) (*xkmssdk.KeyAttributes, error) {
	f.keyAttrsHandles = append(f.keyAttrsHandles, handle)
	if f.keyAttrsErr != nil {
		return nil, f.keyAttrsErr
	}
	return &xkmssdk.KeyAttributes{CN: "parent", TPMPolicy: xkmssdk.TPMPolicyPlatform}, nil
}

func (f *fakeTPM) Seal(_ context.Context, data []byte, opts *xkmssdk.SealOptions) (*xkmssdk.SealedData, error) {
	f.sealOpts = opts
	f.sealedKey = data
	if f.sealErr != nil {
		return nil, f.sealErr
	}
	return &xkmssdk.SealedData{TPMPublic: []byte("pub"), TPMPrivate: []byte("priv")}, nil
}

func (f *fakeTPM) ReadPCRs(_ []uint) ([]xkmssdk.PCRBank, error) {
	return nil, f.readPCRsErr
}

func (f *fakeTPM) Close() error { return f.closeErr }

func (f *fakeTPM) FactoryReset(_ []byte) error {
	f.resetCalls++
	return f.resetErr
}

func (f *fakeTPM) FactoryResetWithClear(_ []byte) error {
	f.resetClearCalls++
	return f.resetErr
}

// fullTPMConfig is a TPM config with every handle the seal paths read set to
// a non-default value, so a test can tell a configured value from a default.
func fullTPMConfig() *xkmssdk.TPMConfig {
	return &xkmssdk.TPMConfig{
		PlatformPCR:     23,
		PlatformPCRBank: "sha256",
		GoldenPCRs:      []uint{0, 7},
		PlatformSRK:     &xkmssdk.PlatformSRKConfig{SRKHandle: 0x81000010, PlatformPolicy: false},
		SSRK:            &xkmssdk.SRKConfig{Handle: 0x81000011},
	}
}

func newFakeExecutor(tpm *fakeTPM, cfg *Config) *Executor {
	e := &Executor{logger: testLogger(), config: cfg}
	if tpm != nil {
		e.tpm = tpm
	}
	return e
}

func TestExecutor_HandleGetters(t *testing.T) {
	tests := []struct {
		name         string
		tpm          *fakeTPM
		wantSRK      xkmssdk.TPMHandle
		wantSSRK     xkmssdk.TPMHandle
		wantPolicy   bool
		wantStratSRK uint32
	}{
		{"no tpm uses defaults", nil, 0x81000002, 0x81000001, true, 0x81000002},
		{"nil config uses defaults", &fakeTPM{}, 0x81000002, 0x81000001, true, 0x81000002},
		{"zero handles use defaults", &fakeTPM{cfg: &xkmssdk.TPMConfig{
			PlatformSRK: &xkmssdk.PlatformSRKConfig{PlatformPolicy: false},
			SSRK:        &xkmssdk.SRKConfig{},
		}}, 0x81000002, 0x81000001, false, 0x81000002},
		{"configured handles win", &fakeTPM{cfg: fullTPMConfig()}, 0x81000010, 0x81000011, false, 0x81000010},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newFakeExecutor(tt.tpm, DefaultConfig())
			s := NewFirstbootSealStrategy(e, nil, testLogger())

			if got := e.getPlatformKeystoreSRKHandle(); got != tt.wantSRK {
				t.Errorf("executor SRK handle = 0x%x, want 0x%x", got, tt.wantSRK)
			}
			if got := e.getSSRKHandle(); got != tt.wantSSRK {
				t.Errorf("executor SSRK handle = 0x%x, want 0x%x", got, tt.wantSSRK)
			}
			if got := e.getPlatformPolicy(); got != tt.wantPolicy {
				t.Errorf("executor platform policy = %v, want %v", got, tt.wantPolicy)
			}
			if got := s.getPlatformKeystoreSRKHandle(); got != tt.wantStratSRK {
				t.Errorf("strategy SRK handle = 0x%x, want 0x%x", got, tt.wantStratSRK)
			}
			if got := s.getSSRKHandle(); got != uint32(tt.wantSSRK) {
				t.Errorf("strategy SSRK handle = 0x%x, want 0x%x", got, tt.wantSSRK)
			}
			if got := s.getPlatformPolicy(); got != tt.wantPolicy {
				t.Errorf("strategy platform policy = %v, want %v", got, tt.wantPolicy)
			}
			// Without an installer config the LUKS seal parent is the
			// Platform KeyStore SRK.
			if got := s.getLUKSSealParentHandle(); got != tt.wantStratSRK {
				t.Errorf("LUKS seal parent = 0x%x, want 0x%x", got, tt.wantStratSRK)
			}
		})
	}
}

func TestExecutor_CloseAndBackend(t *testing.T) {
	e := newFakeExecutor(&fakeTPM{closeErr: errFakeTPM}, DefaultConfig())
	if err := e.Close(); !errors.Is(err, errFakeTPM) {
		t.Errorf("Close() = %v, want the TPM close error", err)
	}
	if e.Backend() != nil {
		t.Error("Backend() should return the unset backend as nil")
	}

	e = newFakeExecutor(&fakeTPM{}, DefaultConfig())
	if err := e.Close(); err != nil {
		t.Errorf("Close() = %v, want nil", err)
	}
	e.flushTPMContext()
}

// sealFunc is the shape shared by the three executor seal constructors.
type sealFunc func(e *Executor, ctx context.Context, key []byte) ([]byte, []byte, error)

func TestExecutor_CreateSealedObjects(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	constructors := []struct {
		name          string
		seal          sealFunc
		wantHandle    xkmssdk.TPMHandle
		parentErr     error
		wantCN        string
		wantObjPolicy bool
	}{
		{"pcr seal", func(e *Executor, ctx context.Context, k []byte) ([]byte, []byte, error) {
			return e.createPCRSealedObjects(ctx, k, []uint{7})
		}, 0x81000011, ErrSSRKNotAccessible, "luks-root-pcr", true},
		{"upgrade seal", (*Executor).createSealedObjects, 0x81000011, ErrSSRKNotAccessible, "luks-upgrade-seal", false},
		{"platform keystore seal", (*Executor).createPlatformKeystoreSealedObjects, 0x81000010, ErrPlatformSRKNotAccessible, "", true},
	}

	for _, c := range constructors {
		t.Run(c.name+"/no tpm", func(t *testing.T) {
			_, _, err := c.seal(newFakeExecutor(nil, DefaultConfig()), context.Background(), key)
			if !errors.Is(err, ErrTPMNotAvailable) {
				t.Errorf("err = %v, want ErrTPMNotAvailable", err)
			}
		})
		t.Run(c.name+"/parent unavailable", func(t *testing.T) {
			tpm := &fakeTPM{cfg: fullTPMConfig(), keyAttrsErr: errFakeTPM}
			_, _, err := c.seal(newFakeExecutor(tpm, DefaultConfig()), context.Background(), key)
			if !errors.Is(err, c.parentErr) {
				t.Errorf("err = %v, want %v", err, c.parentErr)
			}
			if tpm.sealOpts != nil {
				t.Error("Seal must not run when the parent is unavailable")
			}
		})
		t.Run(c.name+"/seal fails", func(t *testing.T) {
			tpm := &fakeTPM{cfg: fullTPMConfig(), sealErr: errFakeTPM}
			_, _, err := c.seal(newFakeExecutor(tpm, DefaultConfig()), context.Background(), key)
			var wrapped *WrappedError
			if !errors.As(err, &wrapped) || !errors.Is(err, errFakeTPM) {
				t.Errorf("err = %v, want a WrappedError around the seal failure", err)
			}
		})
		t.Run(c.name+"/success", func(t *testing.T) {
			tpm := &fakeTPM{cfg: fullTPMConfig()}
			pub, priv, err := c.seal(newFakeExecutor(tpm, DefaultConfig()), context.Background(), key)
			if err != nil {
				t.Fatalf("seal: %v", err)
			}
			if string(pub) != "pub" || string(priv) != "priv" {
				t.Errorf("blobs = %q/%q, want the TPM's pub/priv", pub, priv)
			}
			if len(tpm.keyAttrsHandles) != 1 || tpm.keyAttrsHandles[0] != c.wantHandle {
				t.Errorf("parent handles = %v, want [0x%x]", tpm.keyAttrsHandles, c.wantHandle)
			}
			attrs := tpm.sealOpts.KeyAttributes
			if c.wantCN != "" && attrs.CN != c.wantCN {
				t.Errorf("sealed object CN = %q, want %q", attrs.CN, c.wantCN)
			}
			if (attrs.TPMPolicy == xkmssdk.TPMPolicyPlatform) != c.wantObjPolicy {
				t.Errorf("sealed object platform policy = %v, want %v", (attrs.TPMPolicy == xkmssdk.TPMPolicyPlatform), c.wantObjPolicy)
			}
			if string(tpm.sealedKey) != string(key) {
				t.Error("the key handed to Seal is not the caller's key")
			}
		})
	}
}

func TestExecutor_CreatePlatformKeystoreSealedObjects_ParentPolicyFromConfig(t *testing.T) {
	tpm := &fakeTPM{cfg: fullTPMConfig()}
	e := newFakeExecutor(tpm, DefaultConfig())
	if _, _, err := e.createPlatformKeystoreSealedObjects(context.Background(), []byte("k")); err != nil {
		t.Fatalf("seal: %v", err)
	}
	// The fake returns a parent with PlatformPolicy=true; the configured
	// platform-srk policy (false) must override it.
	if tpm.sealOpts.KeyAttributes.Parent.TPMPolicy == xkmssdk.TPMPolicyPlatform {
		t.Error("parent platform policy should follow tpm.platform-srk.platform-policy (false)")
	}
}

func TestExecutor_WritePCRBanks_RefusesIncompleteConfig(t *testing.T) {
	noSSRK := fullTPMConfig()
	noSSRK.SSRK = nil
	noSRK := fullTPMConfig()
	noSRK.PlatformSRK = nil

	tests := []struct {
		name    string
		tpm     *fakeTPM
		pcrs    []uint
		wantMsg string
	}{
		{"no pcrs", &fakeTPM{cfg: fullTPMConfig()}, nil, "seal-pcrs not configured"},
		{"no tpm", nil, []uint{7}, "TPM not initialized"},
		{"no config", &fakeTPM{}, []uint{7}, "TPM config not loaded"},
		{"no platform srk", &fakeTPM{cfg: noSRK}, []uint{7}, "PlatformSRK config not set"},
		{"no ssrk", &fakeTPM{cfg: noSSRK}, []uint{7}, "SSRK config not set"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := newFakeExecutor(tt.tpm, DefaultConfig()).writePCRBanks(tt.pcrs)
			var msgErr *MessageError
			if !errors.As(err, &msgErr) || !strings.Contains(msgErr.Msg, tt.wantMsg) {
				t.Errorf("err = %v, want a MessageError containing %q", err, tt.wantMsg)
			}
		})
	}
}

func TestExecutor_SavePCRValues_Errors(t *testing.T) {
	if err := newFakeExecutor(nil, DefaultConfig()).savePCRValues([]uint{7}); !errors.Is(err, ErrTPMNotAvailable) {
		t.Errorf("no tpm: err = %v, want ErrTPMNotAvailable", err)
	}
	tpm := &fakeTPM{readPCRsErr: errFakeTPM}
	if err := newFakeExecutor(tpm, DefaultConfig()).savePCRValues([]uint{7}); !errors.Is(err, errFakeTPM) {
		t.Errorf("read failure: err = %v, want the ReadPCRs error", err)
	}
}

func TestExecutor_ReadKeyFromUpgradeSeals_NoTPM(t *testing.T) {
	key, err := newFakeExecutor(nil, DefaultConfig()).readKeyFromUpgradeSeals(context.Background())
	if !errors.Is(err, ErrTPMNotAvailable) || key != nil {
		t.Errorf("got (%v, %v), want (nil, ErrTPMNotAvailable)", key, err)
	}
}
