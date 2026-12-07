package backends

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"os"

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
// holds the first step; the later steps build on it.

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
