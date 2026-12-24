package backends

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/jeremyhahn/go-trusted-platform/pkg/authenticode"
	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/uefi"
)

// The SPEC luks row replaces the on-device UKI rebuild with a staged
// upgrade: a signed kernel/UKI image is staged, its Secure Boot signature
// is verified against the release signer, luks-root branch `next` is
// updated from the image's reference values, the `.tpmpolicy` binding
// record is rewritten atomically, and the images are swapped. StagedUpgrade
// holds the first step (VerifyStagedImage) and the last (SwapStagedImage);
// the luks-root and `.tpmpolicy` steps between them build on it.

var (
	// ErrStagedUpgradeNoSigner is returned when no release signer
	// certificate is configured for the staged upgrade.
	ErrStagedUpgradeNoSigner = errors.New("luks: staged upgrade needs a release signer certificate")

	// ErrStagedImageRejected is returned when a staged image is missing,
	// is not a regular file, or is not signed by the release signer.
	ErrStagedImageRejected = errors.New("luks: staged image rejected")
)

// StagedUpgrade verifies staged kernel/UKI images before they replace the
// running one.
type StagedUpgrade struct {
	releaseSigner *x509.Certificate
	verifier      uefi.UKIVerifier
	logger        *logging.Logger
}

// StagedUpgradeOption configures a StagedUpgrade.
type StagedUpgradeOption func(*StagedUpgrade)

// WithStagedImageVerifier replaces the Authenticode verifier (tests).
func WithStagedImageVerifier(v uefi.UKIVerifier) StagedUpgradeOption {
	return func(u *StagedUpgrade) {
		if v != nil {
			u.verifier = v
		}
	}
}

// NewStagedUpgrade returns a StagedUpgrade that accepts only images signed
// by releaseSigner. The default verifier checks the image's Authenticode
// signature.
func NewStagedUpgrade(releaseSigner *x509.Certificate, logger *logging.Logger, opts ...StagedUpgradeOption) (*StagedUpgrade, error) {
	if releaseSigner == nil {
		return nil, ErrStagedUpgradeNoSigner
	}
	if logger == nil {
		logger = logging.DefaultLogger()
	}
	u := &StagedUpgrade{releaseSigner: releaseSigner, logger: logger}
	for _, opt := range opts {
		opt(u)
	}
	if u.verifier == nil {
		u.verifier = authenticode.NewVerifier(context.Background(), logger)
	}
	return u, nil
}

// NewStagedUpgradeFromConfig builds the StagedUpgrade from platformd's
// `luks` section. With no release signer configured it returns nil, nil:
// the staged upgrade stays off. An unreadable signer certificate returns
// the *config.ErrReleaseSignerCert.
func NewStagedUpgradeFromConfig(cfg *config.LUKS, logger *logging.Logger, opts ...StagedUpgradeOption) (*StagedUpgrade, error) {
	signer, err := cfg.LoadReleaseSigner()
	if err != nil || signer == nil {
		return nil, err
	}
	return NewStagedUpgrade(signer, logger, opts...)
}

// WithLUKSStagedUpgrade hands the LUKS backend the staged kernel/UKI
// upgrade. Nil leaves it off.
func WithLUKSStagedUpgrade(u *StagedUpgrade) LUKSBackendOption {
	return func(b *LUKSBackend) { b.stagedUpgrade = u }
}

// StagedUpgrade returns the staged kernel/UKI upgrade the backend was
// given, or nil when no release signer is configured.
func (b *LUKSBackend) StagedUpgrade() *StagedUpgrade {
	return b.stagedUpgrade
}

// VerifyStagedImage checks that the image at path is a regular file whose
// Secure Boot (Authenticode) signature verifies and whose signing
// certificate is the release signer. Any failure wraps
// ErrStagedImageRejected.
func (u *StagedUpgrade) VerifyStagedImage(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrStagedImageRejected, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", ErrStagedImageRejected, path)
	}
	if err := uefi.VerifySignedUKI(u.verifier, path, u.releaseSigner, u.logger); err != nil {
		return fmt.Errorf("%w: %w", ErrStagedImageRejected, err)
	}
	return nil
}

// SwapStagedImage is the swap step of the staged upgrade: it copies the
// image at stagedPath into a temporary file beside bootPath, verifies that
// copy with VerifyStagedImage and renames it over bootPath. The bytes that
// are verified are the bytes installed, so a staged file changed after the
// check cannot reach the boot path. The new image keeps the mode of the one
// it replaces (0644 for a new one); the rename and the directory are synced
// so the swap survives a power cut whole or not at all. On any failure the
// temporary copy is removed and bootPath is left as it was. Updating
// luks-root branch `next` and the `.tpmpolicy` record must come first.
func (u *StagedUpgrade) SwapStagedImage(stagedPath, bootPath string) (err error) {
	src, err := os.Open(stagedPath)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrStagedImageRejected, err)
	}
	defer func() { _ = src.Close() }()
	if info, statErr := src.Stat(); statErr != nil {
		return fmt.Errorf("%w: %w", ErrStagedImageRejected, statErr)
	} else if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", ErrStagedImageRejected, stagedPath)
	}

	mode := os.FileMode(0o644)
	if info, statErr := os.Stat(bootPath); statErr == nil {
		mode = info.Mode().Perm()
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("luks staged upgrade: boot image %s: %w", bootPath, statErr)
	}

	dir := filepath.Dir(bootPath)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(bootPath)+".staged-*")
	if err != nil {
		return fmt.Errorf("luks staged upgrade: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err = io.Copy(tmp, src); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("luks staged upgrade: copying %s: %w", stagedPath, err)
	}
	if err := setStagedImageMode(tmpPath, mode); err != nil {
		return err
	}
	if verifyErr := u.VerifyStagedImage(tmpPath); verifyErr != nil {
		return verifyErr
	}
	if err = os.Rename(tmpPath, bootPath); err != nil {
		return fmt.Errorf("luks staged upgrade: swapping %s: %w", bootPath, err)
	}
	if d, openErr := os.Open(dir); openErr == nil {
		syncErr := d.Sync()
		_ = d.Close()
		if syncErr != nil {
			u.logger.Warnf("luks staged upgrade: syncing %s after the swap: %v", dir, syncErr)
		}
	}
	return nil
}

// chmodStagedImage sets the copy's mode; tests swap it to act as a
// filesystem that refuses chmod.
var chmodStagedImage = os.Chmod

// setStagedImageMode gives the copy that replaces the boot image the replaced
// image's mode. A filesystem without Unix modes (a vfat ESP mounted without
// quiet) refuses chmod; the copy is still installed when the mode the mount
// gives it grants nothing beyond mode, and refused when it is broader.
func setStagedImageMode(path string, mode os.FileMode) error {
	chmodErr := chmodStagedImage(path, mode)
	if chmodErr == nil {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("luks staged upgrade: %w", errors.Join(chmodErr, err))
	}
	if extra := info.Mode().Perm() &^ mode; extra != 0 {
		return fmt.Errorf("luks staged upgrade: %s has mode %v, broader than %v: %w",
			path, info.Mode().Perm(), mode, chmodErr)
	}
	return nil
}

// TPMPolicyRecordName is the file name of the `.tpmpolicy` binding record that
// sits beside the sealed object on the ESP.
const TPMPolicyRecordName = ".tpmpolicy"

// tpmPolicyRecordRename is the swap step of WriteTPMPolicyRecord; tests
// replace it to simulate a crash before the swap.
var tpmPolicyRecordRename = os.Rename

// ReadTPMPolicyRecord returns the bytes of the `.tpmpolicy` binding record at
// path. The record is opaque here: go-xkms owns its codec. A missing record
// returns an error that wraps os.ErrNotExist.
func ReadTPMPolicyRecord(path string) ([]byte, error) {
	record, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("luks tpmpolicy record: %w", err)
	}
	return record, nil
}

// WriteTPMPolicyRecord replaces the `.tpmpolicy` binding record at path with
// record atomically: the bytes go to a synced temporary file in the same
// directory, which is renamed over the old record, and the directory is
// synced. A crash leaves either the old record or the new one, never a mix.
// The record is opaque bytes; an empty record is refused.
func WriteTPMPolicyRecord(path string, record []byte) (err error) {
	if len(record) == 0 {
		return errors.New("luks tpmpolicy record: refusing to write an empty record")
	}
	mode := os.FileMode(0o600)
	if info, statErr := os.Stat(path); statErr == nil {
		mode = info.Mode().Perm()
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("luks tpmpolicy record: %w", statErr)
	}

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".new-*")
	if err != nil {
		return fmt.Errorf("luks tpmpolicy record: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err = tmp.Write(record); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("luks tpmpolicy record: writing %s: %w", tmpPath, err)
	}
	if err = os.Chmod(tmpPath, mode); err != nil {
		return fmt.Errorf("luks tpmpolicy record: %w", err)
	}
	if err = tpmPolicyRecordRename(tmpPath, path); err != nil {
		return fmt.Errorf("luks tpmpolicy record: swapping %s: %w", path, err)
	}
	if d, openErr := os.Open(dir); openErr == nil {
		syncErr := d.Sync()
		_ = d.Close()
		if syncErr != nil {
			return fmt.Errorf("luks tpmpolicy record: syncing %s: %w", dir, syncErr)
		}
	}
	return nil
}
