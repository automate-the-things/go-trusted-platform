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
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/luks"
	"github.com/stretchr/testify/mock"
)

func TestNewTPMPCRStrategy(t *testing.T) {
	logger := logging.DefaultLogger()
	platform := createTestPlatform()

	strategy := NewTPMPCRStrategy(platform, logger)

	if strategy == nil {
		t.Fatal("NewTPMPCRStrategy returned nil")
	}

	if strategy.Name() != "TPM-PCR" {
		t.Errorf("expected name TPM-PCR, got %s", strategy.Name())
	}

	if strategy.Priority() != 1 {
		t.Errorf("expected priority 1, got %d", strategy.Priority())
	}
}

func TestTPMPCRStrategyCanUnlockNoTPM(t *testing.T) {
	logger := logging.DefaultLogger()
	platform := createTestPlatform()
	platform.TPM = nil

	strategy := NewTPMPCRStrategy(platform, logger)

	ctx := context.Background()
	volume := &luks.VolumeConfig{
		DevicePath:  "/dev/sda2",
		MappingName: "cryptroot",
	}

	if strategy.CanUnlock(ctx, volume) {
		t.Error("expected CanUnlock to return false when TPM is nil")
	}
}

func TestTPMPCRStrategyGetEFIPath(t *testing.T) {
	logger := logging.DefaultLogger()
	platform := createTestPlatform()

	strategy := NewTPMPCRStrategy(platform, logger)

	path := strategy.getEFIPath()
	if path != pcrEfiMountPoint {
		t.Errorf("expected EFI path %s, got %s", pcrEfiMountPoint, path)
	}
}

func TestTPMPCRStrategyGetPlatformKeystoreSRKHandleDefault(t *testing.T) {
	logger := logging.DefaultLogger()
	platform := createTestPlatform()
	platform.TPM = nil

	strategy := NewTPMPCRStrategy(platform, logger)

	handle := strategy.getPlatformKeystoreSRKHandle()
	if handle != 0x81000002 {
		t.Errorf("expected default handle 0x81000002, got 0x%08x", handle)
	}
}

func TestTPMPCRStrategyGetPlatformPolicyDefault(t *testing.T) {
	logger := logging.DefaultLogger()
	platform := createTestPlatform()
	platform.TPM = nil

	strategy := NewTPMPCRStrategy(platform, logger)

	policy := strategy.getPlatformPolicy()
	if !policy {
		t.Error("expected default platform policy to be true")
	}
}

// TestSealedObjectAttrs_TwoAxes asserts the seal/unseal contract on the
// two-axes model (#52): the CHILD (sealed object) is PCR-bound —
// PlatformPolicy true — for BOTH parent SRK authorization modes, and the
// parent's configured mode travels only on the parent attributes. Install
// and unsealPlatformKeyStore both build their attributes through this
// helper, so this is the producer/consumer agreement test.
func TestSealedObjectAttrs_TwoAxes(t *testing.T) {
	for _, parentMode := range []bool{true, false} {
		parent := &xkmssdk.KeyAttributes{
			CN: "platform-keystore-srk",
		}
		if parentMode {
			parent.TPMPolicy = xkmssdk.TPMPolicyPlatform
		}
		attrs := sealedObjectAttrs("luks-root", parent)

		if attrs.TPMPolicy != xkmssdk.TPMPolicyPlatform {
			t.Errorf("parent mode %v: sealed object must ALWAYS be PCR-bound (PlatformPolicy=true)", parentMode)
		}
		if (attrs.Parent.TPMPolicy == xkmssdk.TPMPolicyPlatform) != parentMode {
			t.Errorf("parent mode %v: parent authorization mode must be preserved, got %v",
				parentMode, (attrs.Parent.TPMPolicy == xkmssdk.TPMPolicyPlatform))
		}
		if attrs.CN != "luks-root" {
			t.Errorf("CN = %q, want luks-root", attrs.CN)
		}
		if attrs.KeyType != xkmssdk.KeyTypeHMAC {
			t.Errorf("KeyType = %v, want KeyTypeHMAC", attrs.KeyType)
		}
	}
}

func TestCov964bTPMConfigGetters(t *testing.T) {
	tests := []struct {
		name       string
		tpm        xkmssdk.TrustedPlatformModule
		wantPKSRK  xkmssdk.TPMHandle
		wantPolicy bool
		wantSSRK   xkmssdk.TPMHandle
	}{
		{"no TPM", nil, 0x81000002, true, 0x81000001},
		{"nil config", &cov964bTPM{}, 0x81000002, true, 0x81000001},
		{"no SRK sections", &cov964bTPM{config: &xkmssdk.TPMConfig{}}, 0x81000002, true, 0x81000001},
		{
			"zero handles keep the defaults, policy read as set",
			&cov964bTPM{config: &xkmssdk.TPMConfig{
				PlatformSRK: &xkmssdk.PlatformSRKConfig{PlatformPolicy: false},
				SSRK:        &xkmssdk.SRKConfig{},
			}},
			0x81000002, false, 0x81000001,
		},
		{
			"configured handles and policy",
			&cov964bTPM{config: &xkmssdk.TPMConfig{
				PlatformSRK: &xkmssdk.PlatformSRKConfig{SRKHandle: 0x81000010, PlatformPolicy: true},
				SSRK:        &xkmssdk.SRKConfig{Handle: 0x81000011},
			}},
			0x81000010, true, 0x81000011,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := cov964bPlatform(tt.tpm)
			pcr := NewTPMPCRStrategy(p, logging.DefaultLogger())
			upgrade := NewTPMUpgradeStrategy(p, logging.DefaultLogger())
			if got := pcr.getPlatformKeystoreSRKHandle(); got != tt.wantPKSRK {
				t.Errorf("getPlatformKeystoreSRKHandle = %#x, want %#x", got, tt.wantPKSRK)
			}
			if got := pcr.getPlatformPolicy(); got != tt.wantPolicy {
				t.Errorf("getPlatformPolicy = %v, want %v", got, tt.wantPolicy)
			}
			if got := upgrade.getSSRKHandle(); got != tt.wantSSRK {
				t.Errorf("getSSRKHandle = %#x, want %#x", got, tt.wantSSRK)
			}
		})
	}
}

func TestCov964bExtendPlatformPCR(t *testing.T) {
	t.Run("no TPM", func(t *testing.T) {
		s := NewTPMPCRStrategy(cov964bPlatform(nil), logging.DefaultLogger())
		cov964bMessage(t, s.extendPlatformPCR(context.Background()), "TPM not available for PCR extension")
	})

	tests := []struct {
		name         string
		tpm          *cov964bTPM
		wantErr      error
		wantPolicies int
	}{
		{"already extended", &cov964bTPM{extended: true}, nil, 0},
		{"state unreadable still extends", &cov964bTPM{extendedErr: cov964bErrExtended}, nil, 1},
		{"policy fails", &cov964bTPM{policyErr: cov964bErrPolicy}, cov964bErrPolicy, 1},
		{"extends", &cov964bTPM{}, nil, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := NewTPMPCRStrategy(cov964bPlatform(tt.tpm), logging.DefaultLogger())
			err := s.extendPlatformPCR(context.Background())
			if tt.wantErr != nil {
				cov964bWrapped(t, err, "failed to extend platform PCR", tt.wantErr)
			} else if err != nil {
				t.Fatalf("extendPlatformPCR: %v", err)
			}
			if tt.tpm.policyCalls != tt.wantPolicies {
				t.Errorf("CreatePlatformPolicy calls = %d, want %d", tt.tpm.policyCalls, tt.wantPolicies)
			}
			extended, readErr := tt.tpm.IsPlatformPCRExtended()
			if readErr != nil || extended != (tt.wantErr == nil) {
				t.Errorf("IsPlatformPCRExtended = %v, %v; want %v", extended, readErr, tt.wantErr == nil)
			}
		})
	}
}

func TestCov964bUnsealPlatformKeyStore(t *testing.T) {
	key := []byte("cov964b-luks-key")
	backend := &cov964bBackend{}

	// newTPM seals key once so the files below hold the blobs Unseal accepts.
	newTPM := func(t *testing.T) (*cov964bTPM, string, string) {
		t.Helper()
		tpm := &cov964bTPM{config: &xkmssdk.TPMConfig{
			PlatformSRK: &xkmssdk.PlatformSRKConfig{SRKHandle: 0x81000010, PlatformPolicy: false},
		}}
		sealed, err := tpm.Seal(context.Background(), key, &xkmssdk.SealOptions{})
		if err != nil {
			t.Fatalf("seal: %v", err)
		}
		dir := t.TempDir()
		pub, priv := filepath.Join(dir, pcrPublicFile), filepath.Join(dir, pcrPrivateFile)
		if err := os.MkdirAll(filepath.Dir(pub), 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(pub, sealed.TPMPublic, 0o600); err != nil {
			t.Fatalf("write pub: %v", err)
		}
		if err := os.WriteFile(priv, sealed.TPMPrivate, 0o600); err != nil {
			t.Fatalf("write priv: %v", err)
		}
		return tpm, pub, priv
	}

	tests := []struct {
		name    string
		prepare func(t *testing.T, tpm *cov964bTPM, pub, priv string) (string, string)
		check   func(t *testing.T, err error)
	}{
		{
			name: "key attributes fail",
			prepare: func(_ *testing.T, tpm *cov964bTPM, pub, priv string) (string, string) {
				tpm.keyAttrsErr = cov964bErrKeyAttrs
				return pub, priv
			},
			check: func(t *testing.T, err error) {
				cov964bWrapped(t, err, "failed to get Platform KeyStore SRK attributes", cov964bErrKeyAttrs)
			},
		},
		{
			name: "public blob missing",
			prepare: func(_ *testing.T, _ *cov964bTPM, pub, priv string) (string, string) {
				return pub + ".missing", priv
			},
			check: func(t *testing.T, err error) {
				cov964bWrapped(t, err, "failed to read seal public", fs.ErrNotExist)
			},
		},
		{
			name: "private blob missing",
			prepare: func(_ *testing.T, _ *cov964bTPM, pub, priv string) (string, string) {
				return pub, priv + ".missing"
			},
			check: func(t *testing.T, err error) {
				cov964bWrapped(t, err, "failed to read seal private", fs.ErrNotExist)
			},
		},
		{
			name: "unseal fails",
			prepare: func(_ *testing.T, tpm *cov964bTPM, pub, priv string) (string, string) {
				tpm.unsealErr = cov964bErrUnseal
				return pub, priv
			},
			check: func(t *testing.T, err error) {
				if !errors.Is(err, cov964bErrUnseal) {
					t.Fatalf("err = %v, want %v", err, cov964bErrUnseal)
				}
			},
		},
		{
			name: "tampered public blob is refused",
			prepare: func(t *testing.T, _ *cov964bTPM, pub, priv string) (string, string) {
				if err := os.WriteFile(pub, []byte("tampered"), 0o600); err != nil {
					t.Fatalf("write pub: %v", err)
				}
				return pub, priv
			},
			check: func(t *testing.T, err error) {
				if !errors.Is(err, cov964bErrSealMismatch) {
					t.Fatalf("err = %v, want %v", err, cov964bErrSealMismatch)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tpm, pub, priv := newTPM(t)
			pub, priv = tt.prepare(t, tpm, pub, priv)
			s := NewTPMPCRStrategy(cov964bPlatform(tpm), logging.DefaultLogger())
			got, err := s.unsealPlatformKeyStore(context.Background(), pub, priv, backend)
			if got != nil {
				t.Errorf("key = %x, want nil on failure", got)
			}
			tt.check(t, err)
		})
	}

	t.Run("unseals with the platform keystore SRK", func(t *testing.T) {
		tpm, pub, priv := newTPM(t)
		s := NewTPMPCRStrategy(cov964bPlatform(tpm), logging.DefaultLogger())
		got, err := s.unsealPlatformKeyStore(context.Background(), pub, priv, backend)
		if err != nil {
			t.Fatalf("unsealPlatformKeyStore: %v", err)
		}
		if !bytes.Equal(got, key) {
			t.Errorf("key = %q, want %q", got, key)
		}
		if !reflect.DeepEqual(tpm.keyAttrsHandles, []xkmssdk.TPMHandle{0x81000010}) {
			t.Errorf("KeyAttributes handles = %v, want [0x81000010]", tpm.keyAttrsHandles)
		}
		attrs := tpm.unsealOpts.KeyAttributes
		if attrs.CN != "luks-root" || attrs.StoreType != xkmssdk.StoreSoftware || attrs.TPMPolicy != xkmssdk.TPMPolicyPlatform {
			t.Errorf("unseal attrs = CN %q store %v policy %v; want luks-root, software, PCR-bound",
				attrs.CN, attrs.StoreType, (attrs.TPMPolicy == xkmssdk.TPMPolicyPlatform))
		}
		if attrs.Parent == nil || attrs.Parent.CN != "cov964b-srk" || (attrs.Parent.TPMPolicy == xkmssdk.TPMPolicyPlatform) {
			t.Errorf("parent = %+v, want the SRK with the configured policy (false)", attrs.Parent)
		}
		if tpm.unsealedData.Backend != xkmssdk.BackendTypeTPM2 {
			t.Errorf("sealed data backend = %v, want %v", tpm.unsealedData.Backend, xkmssdk.BackendTypeTPM2)
		}
		if tpm.unsealOpts.Backend != backend {
			t.Errorf("unseal backend = %v, want the backend passed in", tpm.unsealOpts.Backend)
		}
	})
}

func TestCov964bUnlockLUKS(t *testing.T) {
	key := []byte("cov964b-key")
	volume := &luks.VolumeConfig{DevicePath: "/dev/cov964b", MappingName: "cryptroot", AllowDiscards: true, Timeout: 42}
	wantOpts := mock.MatchedBy(func(o *luks.OpenOptions) bool { return o.AllowDiscards && o.Timeout == 42 })

	tests := []struct {
		name    string
		openErr error
	}{
		{"opens", nil},
		{"open fails", cov964bErrOpen},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := cov964bPlatform(&cov964bTPM{})
			lm := cov964bLUKS(t, p)
			lm.On("Open", mock.Anything, "/dev/cov964b", "cryptroot", key, wantOpts).Return(tt.openErr)

			err := NewTPMPCRStrategy(p, logging.DefaultLogger()).unlockLUKS(context.Background(), volume, key)
			if tt.openErr != nil {
				cov964bWrapped(t, err, "LUKS unlock failed", tt.openErr)
			} else if err != nil {
				t.Fatalf("unlockLUKS: %v", err)
			}
			lm.AssertExpectations(t)
		})
	}
}

func TestCov964bPCRInstall(t *testing.T) {
	password := []byte("cov964b-password")
	slots := func() []luks.KeySlot {
		return []luks.KeySlot{{Index: 0, Type: luks.UnlockPassword}, {Index: 3, Type: luks.UnlockTPMPCR}}
	}

	tests := []struct {
		name     string
		tpm      *cov964bTPM
		slots    []luks.KeySlot
		addErr   error
		wantMsg  string
		wantErr  error
		wantMsgE bool
	}{
		{name: "random fails", tpm: &cov964bTPM{randomErr: cov964bErrRandom}, slots: slots(),
			wantMsg: "failed to generate random key", wantErr: cov964bErrRandom},
		{name: "key attributes fail", tpm: &cov964bTPM{keyAttrsErr: cov964bErrKeyAttrs}, slots: slots(),
			wantMsg: "failed to get Platform KeyStore SRK attributes", wantErr: cov964bErrKeyAttrs},
		{name: "seal fails", tpm: &cov964bTPM{sealErr: cov964bErrSeal}, slots: slots(),
			wantMsg: "failed to seal key", wantErr: cov964bErrSeal},
		{name: "no TPM-PCR slot", tpm: &cov964bTPM{}, slots: []luks.KeySlot{{Index: 0, Type: luks.UnlockPassword}},
			wantMsg: "no TPM-PCR key slot configured", wantMsgE: true},
		{name: "add key fails", tpm: &cov964bTPM{}, slots: slots(), addErr: cov964bErrAddKey,
			wantMsg: "failed to add key to LUKS slot 3", wantErr: cov964bErrAddKey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := cov964bPlatform(tt.tpm)
			lm := cov964bLUKS(t, p)
			if tt.addErr != nil {
				lm.On("AddKey", mock.Anything, "/dev/cov964b", password, mock.Anything, mock.Anything).Return(tt.addErr)
			}
			volume := &luks.VolumeConfig{DevicePath: "/dev/cov964b", MappingName: "cryptroot", KeySlots: tt.slots}

			err := NewTPMPCRStrategy(p, logging.DefaultLogger()).Install(context.Background(), volume, password)
			if tt.wantMsgE {
				cov964bMessage(t, err, tt.wantMsg)
			} else {
				cov964bWrapped(t, err, tt.wantMsg, tt.wantErr)
			}
			for _, slot := range volume.KeySlots {
				if slot.Attrs != nil || slot.SealedData != nil {
					t.Errorf("slot %d carries seal data after a failed install", slot.Index)
				}
			}
			lm.AssertExpectations(t)
		})
	}

	t.Run("installs the sealed key in the TPM-PCR slot", func(t *testing.T) {
		tpm := &cov964bTPM{}
		p := cov964bPlatform(tpm)
		lm := cov964bLUKS(t, p)
		lm.On("AddKey", mock.Anything, "/dev/cov964b", password, mock.Anything, mock.Anything).Return(nil)
		volume := &luks.VolumeConfig{DevicePath: "/dev/cov964b", MappingName: "cryptroot", KeySlots: slots()}

		if err := NewTPMPCRStrategy(p, logging.DefaultLogger()).Install(context.Background(), volume, password); err != nil {
			t.Fatalf("Install: %v", err)
		}

		attrs := tpm.sealOpts.KeyAttributes
		if attrs.CN != "luks-root-platform-cryptroot" || attrs.TPMPolicy != xkmssdk.TPMPolicyPlatform {
			t.Errorf("seal attrs = CN %q policy %v; want luks-root-platform-cryptroot, PCR-bound", attrs.CN, (attrs.TPMPolicy == xkmssdk.TPMPolicyPlatform))
		}
		if tpm.sealOpts.Backend != p.Backend {
			t.Errorf("seal backend = %v, want the platform backend", tpm.sealOpts.Backend)
		}
		if len(tpm.sealedKey) != 32 {
			t.Errorf("sealed key is %d bytes, want 32", len(tpm.sealedKey))
		}

		args := lm.Calls[0].Arguments
		if added := args.Get(3).([]byte); !bytes.Equal(added, tpm.sealedKey) {
			t.Errorf("LUKS got key %x, want the sealed key", added)
		}
		if opts := args.Get(4).(*luks.AddKeyOptions); opts.KeySlot == nil || *opts.KeySlot != 3 {
			t.Errorf("AddKey slot = %v, want 3", opts.KeySlot)
		}

		slot := volume.KeySlots[1]
		if slot.Attrs != attrs || slot.SealedData != tpm.sealed {
			t.Errorf("slot 3 = attrs %p sealed %p; want the sealed attrs and data", slot.Attrs, slot.SealedData)
		}
		if volume.KeySlots[0].Attrs != nil {
			t.Error("password slot was given seal data")
		}
		unsealed, err := tpm.Unseal(context.Background(), slot.SealedData, &xkmssdk.UnsealOptions{KeyAttributes: attrs})
		if err != nil || !bytes.Equal(unsealed, tpm.sealedKey) {
			t.Errorf("stored seal unseals to %x, %v; want the LUKS key", unsealed, err)
		}
	})
}

func TestCov964bDeleteInsecureUpgradeSealsWithoutSeals(t *testing.T) {
	dir := t.TempDir()
	keep := filepath.Join(dir, pcrPublicFile)
	if err := os.MkdirAll(filepath.Dir(keep), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(keep, []byte("platform seal"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	NewTPMPCRStrategy(cov964bPlatform(&cov964bTPM{}), logging.DefaultLogger()).deleteInsecureUpgradeSeals(dir)

	entries, err := os.ReadDir(filepath.Dir(keep))
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(keep) {
		t.Errorf("dir entries = %v, want only %s", entries, filepath.Base(keep))
	}
	if got, err := os.ReadFile(keep); err != nil || string(got) != "platform seal" {
		t.Errorf("platform seal = %q, %v; want it untouched", got, err)
	}
}
