package app

import (
	"os"
	"path/filepath"

	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
)

// ekTrustAnchorsFile names the PEM file, under the platform CA directory,
// holding the platform CA's own certificate chain as endorsement key trust
// anchors.
const ekTrustAnchorsFile = "ek-trust-anchors.pem"

// ekTrustAnchorsPath is where writeEKTrustAnchors places the platform CA's
// chain: <platform-dir>/ca/ek-trust-anchors.pem.
func (app *App) ekTrustAnchorsPath() string {
	return filepath.Join(app.PlatformDir, "ca", ekTrustAnchorsFile)
}

// newOf returns a new zero value of the type p points to. The SDK re-exports
// the CA configuration but not the TCG trust-anchor types its fields carry,
// and the layer guard forbids importing go-xkms for them, so the values are
// built from the field's own type.
func newOf[T any](_ *T) *T {
	return new(T)
}

// applyEKTrustAnchors sets cfg.TCGConfig to the endorsement key trust anchors
// the CA verifies an EK certificate chain against before it issues an IAK or
// IDevID credential: every anchor the operator configured under
// certificate-authority.tcg-config.trust-anchors, plus the platform CA's own
// chain (ekTrustAnchorsPath). The platform CA issues the EK certificate of a
// TPM that has none (ImportEndorsementKeyCertificate), so that chain must
// anchor it; a manufacturer-endorsed TPM still needs its manufacturer root
// configured. The check itself is not relaxed: the CA verifies the full
// chain and the tcg-kp-EKCertificate EKU against this pool.
func (app *App) applyEKTrustAnchors(cfg *quicbaasca.CAConfig) {
	tcg := newOf(cfg.TCGConfig)
	anchors := newOf(tcg.TrustAnchors)
	if app.CAConfig != nil && app.CAConfig.TCGConfig != nil && app.CAConfig.TCGConfig.TrustAnchors != nil {
		configured := app.CAConfig.TCGConfig.TrustAnchors
		anchors.EmbeddedRoots = append(anchors.EmbeddedRoots, configured.EmbeddedRoots...)
		anchors.ExternalRootPaths = append(anchors.ExternalRootPaths, configured.ExternalRootPaths...)
	}
	anchors.ExternalRootPaths = append(anchors.ExternalRootPaths, app.ekTrustAnchorsPath())
	tcg.TrustAnchors = anchors
	cfg.TCGConfig = tcg
}

// writeEKTrustAnchors writes the issuing CA's certificate chain (issuing CA
// to root) to ekTrustAnchorsPath, so the anchors applyEKTrustAnchors names
// resolve when the CA first verifies an EK certificate. Called after the CA
// is initialized or loaded, on every start, so the file always matches the
// CA in use.
func (app *App) writeEKTrustAnchors(issuing quicbaasca.TrustedCA) error {
	bundle, err := issuing.CABundle()
	if err != nil {
		return &WrappedError{Msg: "failed to read the CA bundle for the EK trust anchors", Err: err}
	}
	path := app.ekTrustAnchorsPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return &WrappedError{Msg: "failed to create the EK trust anchor directory", Err: err}
	}
	if err := os.WriteFile(path, bundle, 0o600); err != nil {
		return &WrappedError{Msg: "failed to write the EK trust anchors", Err: err}
	}
	return nil
}
