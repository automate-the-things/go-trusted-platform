// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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
	"context"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/fips"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/luks"
	"github.com/stretchr/testify/mock"
)

func TestCov964aFormatLUKSVolume(t *testing.T) {
	ctx := context.Background()
	password := []byte("format-password")

	t.Run("Format error", func(t *testing.T) {
		formatErr := &cov964aError{op: "format"}
		p, luksMock := cov964aPlatform(t, nil, nil)
		luksMock.On("Format", mock.Anything, p.Config.RootDevice, password, mock.Anything).Return(formatErr)
		cov964aWantErr(t, cov964aManager(p).formatLUKSVolume(ctx, password), "LUKS format failed", formatErr)
		luksMock.AssertExpectations(t)
	})

	t.Run("success", func(t *testing.T) {
		p, luksMock := cov964aPlatform(t, nil, nil)
		var opts *luks.FormatOptions
		luksMock.On("Format", mock.Anything, p.Config.RootDevice, password, mock.Anything).
			Run(func(args mock.Arguments) { opts = args.Get(3).(*luks.FormatOptions) }).Return(nil)
		if err := cov964aManager(p).formatLUKSVolume(ctx, password); err != nil {
			t.Fatalf("formatLUKSVolume: %v", err)
		}
		if opts.Cipher != "aes-xts-plain64" || opts.KeySize != 512 || opts.HashAlgorithm != "sha256" ||
			opts.Label != "cryptroot" || opts.KDFType != fips.GetKDF() {
			t.Errorf("FormatOptions = %+v", opts)
		}
		luksMock.AssertExpectations(t)
	})
}

func TestCov964aInstallUnlockStrategies(t *testing.T) {
	ctx := context.Background()
	password := []byte("install-password")

	t.Run("TPM-NoPCR error is wrapped", func(t *testing.T) {
		sealErr := &cov964aError{op: "seal"}
		p, _ := cov964aPlatform(t, &cov964aTPM{sealErr: sealErr}, nil)
		err := cov964aManager(p).installUnlockStrategies(ctx, cov964aVolume(p), password)
		cov964aWantErr(t, err, "failed to install TPM-NoPCR strategy", sealErr)
	})

	t.Run("success seals and enrolls", func(t *testing.T) {
		tpm := &cov964aTPM{}
		p, luksMock := cov964aPlatform(t, tpm, nil)
		luksMock.On("AddKey", mock.Anything, p.Config.RootDevice, password, mock.Anything, mock.Anything).Return(nil)
		if err := cov964aManager(p).installUnlockStrategies(ctx, cov964aVolume(p), password); err != nil {
			t.Fatalf("installUnlockStrategies: %v", err)
		}
		if tpm.sealOpts == nil {
			t.Error("key was not sealed")
		}
		luksMock.AssertExpectations(t)
	})
}

func TestCov964aVerifyInstallation(t *testing.T) {
	ctx := context.Background()

	t.Run("Status error", func(t *testing.T) {
		statusErr := &cov964aError{op: "status"}
		p, luksMock := cov964aPlatform(t, nil, nil)
		luksMock.On("Status", mock.Anything, p.Config.RootDevice).Return(nil, statusErr)
		cov964aWantErr(t, cov964aManager(p).VerifyInstallation(ctx), "failed to get LUKS status", statusErr)
	})

	t.Run("LUKS1 rejected", func(t *testing.T) {
		p, luksMock := cov964aPlatform(t, nil, nil)
		luksMock.On("Status", mock.Anything, p.Config.RootDevice).Return(&luks.VolumeStatus{Version: luks.LUKS1}, nil)
		cov964aWantErr(t, cov964aManager(p).VerifyInstallation(ctx), "expected LUKS2, got 1", nil)
	})

	t.Run("LUKS2 accepted", func(t *testing.T) {
		p, luksMock := cov964aPlatform(t, nil, nil)
		luksMock.On("Status", mock.Anything, p.Config.RootDevice).Return(&luks.VolumeStatus{Version: luks.LUKS2}, nil)
		if err := cov964aManager(p).VerifyInstallation(ctx); err != nil {
			t.Errorf("VerifyInstallation = %v, want nil", err)
		}
	})
}

// TestCov964aInstallEarlyErrors covers Install only up to TPM.Install. The
// fake never lets TPM.Install succeed, because the next step partitions the
// root device with wipefs and parted.
func TestCov964aInstallEarlyErrors(t *testing.T) {
	ctx := context.Background()
	password := []byte("install-password")

	t.Run("invalid config", func(t *testing.T) {
		tpm := &cov964aTPM{installErr: &cov964aError{op: "install"}}
		p, _ := cov964aPlatform(t, tpm, nil)
		p.Config.PCRSelection = nil
		cov964aWantErr(t, cov964aManager(p).Install(ctx, password), "invalid configuration", ErrInvalidConfig)
		if tpm.installCalls != 0 {
			t.Error("TPM.Install called with an invalid config")
		}
	})

	t.Run("XKMSPath under a regular file", func(t *testing.T) {
		tpm := &cov964aTPM{installErr: &cov964aError{op: "install"}}
		p, _ := cov964aPlatform(t, tpm, nil)
		p.Config.XKMSPath = filepath.Join(cov964aRegularFile(t), "xkms")
		cov964aWantErr(t, cov964aManager(p).Install(ctx, password), "failed to create xkms directory", nil)
		if tpm.installCalls != 0 {
			t.Error("TPM.Install called without an xkms directory")
		}
	})

	t.Run("TPM nil", func(t *testing.T) {
		p, _ := cov964aPlatform(t, nil, nil)
		cov964aWantErr(t, cov964aManager(p).Install(ctx, password), "TPM not initialized", nil)
	})

	t.Run("TPM.Install error", func(t *testing.T) {
		installErr := &cov964aError{op: "install"}
		tpm := &cov964aTPM{installErr: installErr}
		p, _ := cov964aPlatform(t, tpm, nil)
		cov964aWantErr(t, cov964aManager(p).Install(ctx, password), "failed to initialize TPM", installErr)
		if tpm.installCalls != 1 {
			t.Errorf("TPM.Install calls = %d, want 1", tpm.installCalls)
		}
	})
}
