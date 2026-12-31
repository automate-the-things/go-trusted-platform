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
	"os"
	"path/filepath"
	"testing"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/jeremyhahn/go-trusted-platform/pkg/fips"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/luks"
	"github.com/stretchr/testify/mock"
)

func TestNewTPMNoPCRStrategy(t *testing.T) {
	logger := logging.DefaultLogger()
	platform := createTestPlatform()

	strategy := NewTPMNoPCRStrategy(platform, logger)

	if strategy == nil {
		t.Fatal("NewTPMNoPCRStrategy returned nil")
	}

	if strategy.Name() != "TPM-NoPCR" {
		t.Errorf("expected name TPM-NoPCR, got %s", strategy.Name())
	}

	if strategy.Priority() != 5 {
		t.Errorf("expected priority 5, got %d", strategy.Priority())
	}
}

func TestTPMNoPCRStrategyGetPlatformKeystoreSRKHandleDefault(t *testing.T) {
	logger := logging.DefaultLogger()
	platform := createTestPlatform()
	platform.TPM = nil

	strategy := NewTPMNoPCRStrategy(platform, logger)

	handle := strategy.getPlatformKeystoreSRKHandle()
	if handle != 0x81000002 {
		t.Errorf("expected default handle 0x81000002, got 0x%08x", handle)
	}
}

func TestTPMNoPCRStrategyGetPlatformPolicyDefault(t *testing.T) {
	logger := logging.DefaultLogger()
	platform := createTestPlatform()
	platform.TPM = nil

	strategy := NewTPMNoPCRStrategy(platform, logger)

	policy := strategy.getPlatformPolicy()
	if !policy {
		t.Error("expected default platform policy to be true")
	}
}

const cov964aSRKHandle = uint32(0x81000005)

// cov964aSeedSealed writes the fake's blobs to XKMSPath and primes the fake
// as if Seal had produced them for key.
func cov964aSeedSealed(t *testing.T, p *Platform, tpm *cov964aTPM, key []byte) {
	t.Helper()
	if err := os.MkdirAll(p.Config.XKMSPath, 0o700); err != nil {
		t.Fatalf("mkdir xkms: %v", err)
	}
	cov964aWrite(t, filepath.Join(p.Config.XKMSPath, "seal.pub"), cov964aPubBlob)
	cov964aWrite(t, filepath.Join(p.Config.XKMSPath, "seal.priv"), cov964aPrivBlob)
	tpm.sealed = &xkmssdk.SealedData{TPMPublic: cov964aPubBlob, TPMPrivate: cov964aPrivBlob}
	tpm.sealedKey = key
}

// cov964aAssertSealAttrs checks the attributes both Seal and Unseal receive.
func cov964aAssertSealAttrs(t *testing.T, attrs *xkmssdk.KeyAttributes, parentPolicy bool) {
	t.Helper()
	if attrs == nil {
		t.Fatal("KeyAttributes not passed")
	}
	if attrs.CN != "luks-root-nopcr" {
		t.Errorf("CN = %q, want luks-root-nopcr", attrs.CN)
	}
	if attrs.KeyType != xkmssdk.KeyTypeHMAC {
		t.Errorf("KeyType = %v, want HMAC", attrs.KeyType)
	}
	if attrs.TPMPolicy == xkmssdk.TPMPolicyPlatform {
		t.Error("sealed object PlatformPolicy = true, want false")
	}
	if attrs.Parent == nil {
		t.Fatal("Parent attributes not set")
	}
	if (attrs.Parent.TPMPolicy == xkmssdk.TPMPolicyPlatform) != parentPolicy {
		t.Errorf("parent PlatformPolicy = %v, want %v", (attrs.Parent.TPMPolicy == xkmssdk.TPMPolicyPlatform), parentPolicy)
	}
}

func cov964aConfig(handle uint32, policy bool) *xkmssdk.TPMConfig {
	return &xkmssdk.TPMConfig{
		PlatformSRK: &xkmssdk.PlatformSRKConfig{SRKHandle: handle, PlatformPolicy: policy},
	}
}

func TestCov964aNoPCRPlatformSRKSettings(t *testing.T) {
	const defaultHandle = uint32(0x81000002)

	cases := []struct {
		name       string
		tpm        *cov964aTPM
		wantHandle uint32
		wantPolicy bool
	}{
		{"TPM nil", nil, defaultHandle, true},
		{"Config nil", &cov964aTPM{}, defaultHandle, true},
		{"PlatformSRK nil", &cov964aTPM{cfg: &xkmssdk.TPMConfig{}}, defaultHandle, true},
		{"zero handle", &cov964aTPM{cfg: cov964aConfig(0, false)}, defaultHandle, false},
		{"handle and policy set", &cov964aTPM{cfg: cov964aConfig(cov964aSRKHandle, false)}, cov964aSRKHandle, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, _ := cov964aPlatform(t, tc.tpm, nil)
			s := NewTPMNoPCRStrategy(p, logging.DefaultLogger())
			if got := s.getPlatformKeystoreSRKHandle(); got != tc.wantHandle {
				t.Errorf("handle = %#x, want %#x", got, tc.wantHandle)
			}
			if got := s.getPlatformPolicy(); got != tc.wantPolicy {
				t.Errorf("policy = %v, want %v", got, tc.wantPolicy)
			}
		})
	}
}

func TestCov964aNoPCRCanUnlock(t *testing.T) {
	ctx := context.Background()

	t.Run("TPM nil", func(t *testing.T) {
		p, _ := cov964aPlatform(t, nil, nil)
		cov964aSeedSealed(t, p, &cov964aTPM{}, nil)
		if NewTPMNoPCRStrategy(p, logging.DefaultLogger()).CanUnlock(ctx, cov964aVolume(p)) {
			t.Error("CanUnlock = true without a TPM")
		}
	})

	t.Run("seal.pub missing", func(t *testing.T) {
		p, _ := cov964aPlatform(t, &cov964aTPM{}, nil)
		if NewTPMNoPCRStrategy(p, logging.DefaultLogger()).CanUnlock(ctx, cov964aVolume(p)) {
			t.Error("CanUnlock = true without seal.pub")
		}
	})

	t.Run("seal.priv missing", func(t *testing.T) {
		p, _ := cov964aPlatform(t, &cov964aTPM{}, nil)
		if err := os.MkdirAll(p.Config.XKMSPath, 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		cov964aWrite(t, filepath.Join(p.Config.XKMSPath, "seal.pub"), cov964aPubBlob)
		if NewTPMNoPCRStrategy(p, logging.DefaultLogger()).CanUnlock(ctx, cov964aVolume(p)) {
			t.Error("CanUnlock = true without seal.priv")
		}
	})

	t.Run("both blobs present", func(t *testing.T) {
		tpm := &cov964aTPM{}
		p, _ := cov964aPlatform(t, tpm, nil)
		cov964aSeedSealed(t, p, tpm, nil)
		if !NewTPMNoPCRStrategy(p, logging.DefaultLogger()).CanUnlock(ctx, cov964aVolume(p)) {
			t.Error("CanUnlock = false with both blobs present")
		}
	})
}

func TestCov964aNoPCRInstall(t *testing.T) {
	ctx := context.Background()
	password := []byte("install-password")

	t.Run("KeyAttributes error", func(t *testing.T) {
		attrsErr := &cov964aError{op: "key attributes"}
		p, _ := cov964aPlatform(t, &cov964aTPM{attrsErr: attrsErr}, nil)
		err := NewTPMNoPCRStrategy(p, logging.DefaultLogger()).Install(ctx, cov964aVolume(p), password)
		cov964aWantErr(t, err, "failed to get Platform KeyStore SRK attributes", attrsErr)
	})

	t.Run("Seal error", func(t *testing.T) {
		sealErr := &cov964aError{op: "seal"}
		p, _ := cov964aPlatform(t, &cov964aTPM{sealErr: sealErr}, nil)
		err := NewTPMNoPCRStrategy(p, logging.DefaultLogger()).Install(ctx, cov964aVolume(p), password)
		cov964aWantErr(t, err, "failed to seal key", sealErr)
		if _, statErr := os.Stat(p.Config.XKMSPath); statErr == nil {
			t.Error("xkms directory created after a failed seal")
		}
	})

	t.Run("XKMSPath under a regular file", func(t *testing.T) {
		p, _ := cov964aPlatform(t, &cov964aTPM{}, nil)
		p.Config.XKMSPath = filepath.Join(cov964aRegularFile(t), "xkms")
		err := NewTPMNoPCRStrategy(p, logging.DefaultLogger()).Install(ctx, cov964aVolume(p), password)
		cov964aWantErr(t, err, "failed to create xkms directory", nil)
	})

	t.Run("AddKey error", func(t *testing.T) {
		addErr := &cov964aError{op: "add key"}
		p, luksMock := cov964aPlatform(t, &cov964aTPM{}, nil)
		luksMock.On("AddKey", mock.Anything, p.Config.RootDevice, password, mock.Anything, mock.Anything).Return(addErr)
		err := NewTPMNoPCRStrategy(p, logging.DefaultLogger()).Install(ctx, cov964aVolume(p), password)
		cov964aWantErr(t, err, "failed to add key to LUKS", addErr)
		luksMock.AssertExpectations(t)
	})

	t.Run("success", func(t *testing.T) {
		tpm := &cov964aTPM{cfg: cov964aConfig(cov964aSRKHandle, false)}
		p, luksMock := cov964aPlatform(t, tpm, nil)
		var addedKey []byte
		var addOpts *luks.AddKeyOptions
		luksMock.On("AddKey", mock.Anything, p.Config.RootDevice, password, mock.Anything, mock.Anything).
			Run(func(args mock.Arguments) {
				addedKey = args.Get(3).([]byte)
				addOpts = args.Get(4).(*luks.AddKeyOptions)
			}).Return(nil)

		if err := NewTPMNoPCRStrategy(p, logging.DefaultLogger()).Install(ctx, cov964aVolume(p), password); err != nil {
			t.Fatalf("Install: %v", err)
		}

		if tpm.attrsHandle != xkmssdk.TPMHandle(cov964aSRKHandle) {
			t.Errorf("KeyAttributes handle = %#x, want %#x", tpm.attrsHandle, cov964aSRKHandle)
		}
		cov964aAssertSealAttrs(t, tpm.sealOpts.KeyAttributes, false)
		if tpm.sealOpts.Backend != p.Backend {
			t.Errorf("Seal backend = %v, want the platform backend", tpm.sealOpts.Backend)
		}
		if len(addedKey) != 32 || !bytes.Equal(addedKey, tpm.sealedKey) {
			t.Errorf("AddKey key (%d bytes) is not the 32-byte sealed key", len(addedKey))
		}
		if addOpts.KeySlot != nil {
			t.Errorf("AddKey KeySlot = %d, want nil", *addOpts.KeySlot)
		}
		if addOpts.KDFType != fips.GetKDF() || addOpts.Hash != fips.GetHash() {
			t.Errorf("AddKey KDF/Hash = %q/%q, want %q/%q", addOpts.KDFType, addOpts.Hash, fips.GetKDF(), fips.GetHash())
		}
		for name, want := range map[string][]byte{"seal.pub": cov964aPubBlob, "seal.priv": cov964aPrivBlob} {
			got, err := os.ReadFile(filepath.Join(p.Config.XKMSPath, name))
			if err != nil || !bytes.Equal(got, want) {
				t.Errorf("%s = %q, %v; want %q", name, got, err, want)
			}
		}
		luksMock.AssertExpectations(t)
	})
}

func TestCov964aNoPCRUnlock(t *testing.T) {
	ctx := context.Background()
	key := bytes.Repeat([]byte{0x5a}, 32)

	t.Run("KeyAttributes error", func(t *testing.T) {
		attrsErr := &cov964aError{op: "key attributes"}
		tpm := &cov964aTPM{attrsErr: attrsErr}
		p, _ := cov964aPlatform(t, tpm, nil)
		cov964aSeedSealed(t, p, tpm, key)
		err := NewTPMNoPCRStrategy(p, logging.DefaultLogger()).Unlock(ctx, cov964aVolume(p))
		cov964aWantErr(t, err, "failed to get Platform KeyStore SRK attributes", attrsErr)
	})

	t.Run("seal.pub missing", func(t *testing.T) {
		p, _ := cov964aPlatform(t, &cov964aTPM{}, nil)
		err := NewTPMNoPCRStrategy(p, logging.DefaultLogger()).Unlock(ctx, cov964aVolume(p))
		cov964aWantErr(t, err, "failed to read seal.pub", os.ErrNotExist)
	})

	t.Run("seal.priv missing", func(t *testing.T) {
		tpm := &cov964aTPM{}
		p, _ := cov964aPlatform(t, tpm, nil)
		cov964aSeedSealed(t, p, tpm, key)
		if err := os.Remove(filepath.Join(p.Config.XKMSPath, "seal.priv")); err != nil {
			t.Fatalf("remove: %v", err)
		}
		err := NewTPMNoPCRStrategy(p, logging.DefaultLogger()).Unlock(ctx, cov964aVolume(p))
		cov964aWantErr(t, err, "failed to read seal.priv", os.ErrNotExist)
	})

	t.Run("Unseal error", func(t *testing.T) {
		unsealErr := &cov964aError{op: "unseal"}
		tpm := &cov964aTPM{unsealErr: unsealErr}
		p, _ := cov964aPlatform(t, tpm, nil)
		cov964aSeedSealed(t, p, tpm, key)
		err := NewTPMNoPCRStrategy(p, logging.DefaultLogger()).Unlock(ctx, cov964aVolume(p))
		cov964aWantErr(t, err, "failed to unseal key", unsealErr)
	})

	t.Run("tampered blob fails to unseal", func(t *testing.T) {
		tpm := &cov964aTPM{}
		p, _ := cov964aPlatform(t, tpm, nil)
		cov964aSeedSealed(t, p, tpm, key)
		cov964aWrite(t, filepath.Join(p.Config.XKMSPath, "seal.priv"), []byte("tampered"))
		err := NewTPMNoPCRStrategy(p, logging.DefaultLogger()).Unlock(ctx, cov964aVolume(p))
		var mismatch *cov964aSealMismatchError
		if !errors.As(err, &mismatch) {
			t.Errorf("Unlock error = %v, want a seal mismatch", err)
		}
	})

	t.Run("Open error", func(t *testing.T) {
		openErr := &cov964aError{op: "open"}
		tpm := &cov964aTPM{}
		p, luksMock := cov964aPlatform(t, tpm, nil)
		cov964aSeedSealed(t, p, tpm, key)
		luksMock.On("Open", mock.Anything, p.Config.RootDevice, "cov964a-root", key, mock.Anything).Return(openErr)
		err := NewTPMNoPCRStrategy(p, logging.DefaultLogger()).Unlock(ctx, cov964aVolume(p))
		cov964aWantErr(t, err, "LUKS open failed", openErr)
		luksMock.AssertExpectations(t)
	})

	t.Run("Install then Unlock round trip", func(t *testing.T) {
		tpm := &cov964aTPM{cfg: cov964aConfig(cov964aSRKHandle, true)}
		p, luksMock := cov964aPlatform(t, tpm, nil)
		volume := cov964aVolume(p)
		password := []byte("install-password")

		var addedKey, openedKey []byte
		var openOpts *luks.OpenOptions
		luksMock.On("AddKey", mock.Anything, p.Config.RootDevice, password, mock.Anything, mock.Anything).
			Run(func(args mock.Arguments) { addedKey = args.Get(3).([]byte) }).Return(nil)
		luksMock.On("Open", mock.Anything, p.Config.RootDevice, "cov964a-root", mock.Anything, mock.Anything).
			Run(func(args mock.Arguments) {
				openedKey = args.Get(3).([]byte)
				openOpts = args.Get(4).(*luks.OpenOptions)
			}).Return(nil)

		s := NewTPMNoPCRStrategy(p, logging.DefaultLogger())
		if err := s.Install(ctx, volume, password); err != nil {
			t.Fatalf("Install: %v", err)
		}
		if err := s.Unlock(ctx, volume); err != nil {
			t.Fatalf("Unlock: %v", err)
		}

		if len(addedKey) != 32 || !bytes.Equal(openedKey, addedKey) {
			t.Error("Open did not receive the key AddKey enrolled")
		}
		if openOpts.KeySlot != nil || !openOpts.AllowDiscards || openOpts.Timeout != 7 {
			t.Errorf("OpenOptions = %+v, want KeySlot nil, AllowDiscards, Timeout 7", openOpts)
		}
		cov964aAssertSealAttrs(t, tpm.unsealOpts.KeyAttributes, true)
		if tpm.unsealOpts.Backend != p.Backend {
			t.Errorf("Unseal backend = %v, want the platform backend", tpm.unsealOpts.Backend)
		}
		luksMock.AssertExpectations(t)
	})
}
