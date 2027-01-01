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

package app

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"log/slog"
	"os"
	"time"

	"github.com/google/go-tpm/tpm2"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"

	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
	"github.com/jeremyhahn/go-trusted-platform/pkg/platform"
	"github.com/jeremyhahn/go-trusted-platform/pkg/provisioning"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util"
)

// HeartbeatConfig is the `heartbeat:` configuration section. When
// enabled on an ACME-enrolled client node, platformd periodically
// reports liveness to the control plane's POST /api/v1/device/heartbeat
// route using the node's TPM-backed IDevID identity over mTLS — the
// same identity FetchProfileAndActivate authenticates with.
type HeartbeatConfig struct {
	// Enabled turns the periodic reporter on. Following the platform's
	// explicit-configuration convention, an absent or disabled section
	// is a no-op.
	Enabled bool `yaml:"enabled" json:"enabled" mapstructure:"enabled"`

	// Interval is the duration between liveness reports. Zero selects
	// DefaultHeartbeatInterval.
	Interval time.Duration `yaml:"interval,omitempty" json:"interval,omitempty" mapstructure:"interval"`

	// CertFile / KeyFile optionally select a file-based mTLS client
	// identity, taking precedence over the TPM-backed IDevID. This
	// mirrors the gatewayd control-plane reporter's contract and exists
	// because a RESTRICTED IDevID signing key cannot produce a TLS
	// CertificateVerify signature (the TPM ticket-hashes the digest), so
	// fleets whose IDevID keys are restricted enroll a dedicated client
	// certificate instead.
	CertFile string `yaml:"cert-file,omitempty" json:"cert_file,omitempty" mapstructure:"cert-file"`
	KeyFile  string `yaml:"key-file,omitempty" json:"key_file,omitempty" mapstructure:"key-file"`

	// CAFile optionally anchors control-plane server verification to an
	// explicit bundle; when empty the platform CA store is tried first,
	// then the operating-system trust store. Verification is never
	// skipped.
	CAFile string `yaml:"ca-file,omitempty" json:"ca_file,omitempty" mapstructure:"ca-file"`
}

// Active reports whether the section is present and enabled.
func (c *HeartbeatConfig) Active() bool {
	return c != nil && c.Enabled
}

// DefaultHeartbeatInterval is the reporting cadence when the section
// does not set one. The WebUI treats a device as online when its last
// heartbeat is under five minutes old, so one minute leaves several
// missed reports of headroom before a node reads as offline.
const DefaultHeartbeatInterval = time.Minute

// MinHeartbeatInterval is the lowest interval StartDeviceHeartbeat
// accepts. It exists to catch unitless YAML values (`interval: 30`
// decodes to 30 nanoseconds) before they become a request hot loop
// against the control plane.
const MinHeartbeatInterval = 10 * time.Second

// StartDeviceHeartbeat launches the periodic liveness reporter. It is a
// no-op when the section is absent/disabled or when the node has no
// ACME client configuration (the control plane does not report to
// itself). The reporter is deliberately fail-soft at runtime: a missing
// IDevID certificate or an unreachable control plane logs and retries
// on the next tick, because liveness reporting must never take a
// working node down. The goroutine exits when ctx is cancelled. It keeps the
// settings it was started with: a configuration reload does not reach it.
func (app *App) StartDeviceHeartbeat(ctx context.Context) error {
	// Idempotent across repeated Init attempts and config reloads: any
	// running reporter is stopped FIRST — including when the section was
	// removed or disabled, so turning heartbeat off actually turns it
	// off — and at most one loop ever exists.
	app.StopDeviceHeartbeat()
	settings := app.heartbeatSettings()
	if !settings.Active() {
		return nil
	}
	if settings.directoryURL == "" {
		app.Logger.Info("heartbeat: no ACME client configuration; reporter not started")
		return nil
	}
	interval := settings.Interval
	if interval == 0 {
		interval = DefaultHeartbeatInterval
	}
	if interval < MinHeartbeatInterval {
		return ErrHeartbeatIntervalTooShort{Interval: interval}
	}
	// A half-configured file identity is an operator configuration bug:
	// refuse startup now, exactly as the section contract promises,
	// instead of leaving the loop to log the same failure every tick.
	if (settings.CertFile == "") != (settings.KeyFile == "") {
		return ErrHeartbeatIdentityIncomplete{CertFile: settings.CertFile, KeyFile: settings.KeyFile}
	}
	serverURL, err := util.ExtractBaseURL(settings.directoryURL)
	if err != nil {
		return &WrappedError{Msg: "heartbeat: failed to extract server URL from ACME directory", Err: err}
	}
	runCtx, cancel := context.WithCancel(ctx)
	app.heartbeatCancel = cancel
	app.Logger.Info("device heartbeat reporter started",
		slog.String("server", serverURL),
		slog.Duration("interval", interval))
	ticks, stop := newHeartbeatTicker(interval)
	go func() {
		defer stop()
		app.runDeviceHeartbeat(runCtx, settings, serverURL, ticks)
	}()
	return nil
}

// newHeartbeatTicker returns the channel that paces the reports and the
// function that stops it; a test replaces it.
var newHeartbeatTicker = func(interval time.Duration) (<-chan time.Time, func()) {
	ticker := time.NewTicker(interval)
	return ticker.C, ticker.Stop
}

// heartbeatSettings is what the reporter reads of the configuration. idevid
// describes its TPM identity: the certificate and the key that signs are both
// taken from it.
type heartbeatSettings struct {
	HeartbeatConfig
	directoryURL string
	idevid       *xkmssdk.IDevIDConfig
}

// heartbeatSettings copies the settings of the reporter at one moment. A
// configuration reload writes into the App's own, so the reporter goroutine must
// not read those.
func (app *App) heartbeatSettings() heartbeatSettings {
	var settings heartbeatSettings
	config.ReadLive(func() {
		if app.HeartbeatConfig != nil {
			settings.HeartbeatConfig = *app.HeartbeatConfig
		}
		if app.ACMEConfig != nil && app.ACMEConfig.Client != nil {
			settings.directoryURL = app.ACMEConfig.Client.DirectoryURL
		}
		if app.TPMConfig.IDevID == nil {
			return
		}
		idevid := *app.TPMConfig.IDevID
		if idevid.ECCConfig != nil {
			ecc := *idevid.ECCConfig
			idevid.ECCConfig = &ecc
		}
		if idevid.RSAConfig != nil {
			rsa := *idevid.RSAConfig
			idevid.RSAConfig = &rsa
		}
		settings.idevid = &idevid
	})
	return settings
}

// StopDeviceHeartbeat cancels the running reporter, if any.
func (app *App) StopDeviceHeartbeat() {
	if app.heartbeatCancel != nil {
		app.heartbeatCancel()
		app.heartbeatCancel = nil
	}
}

// runDeviceHeartbeat is the reporter loop. The provisioning client is
// built lazily on the first tick where the IDevID identity is available
// and then reused; a failed report drops the client so the next tick
// rebuilds it (certificates rotate). It reports on every value of ticks, with
// the settings it was started with.
func (app *App) runDeviceHeartbeat(ctx context.Context, settings heartbeatSettings, serverURL string, ticks <-chan time.Time) {
	var client *provisioning.Client
	for {
		select {
		case <-ctx.Done():
			if client != nil {
				_ = client.Close()
			}
			return
		case <-ticks:
			if client == nil {
				var err error
				client, err = app.newHeartbeatClient(settings, serverURL)
				if err != nil {
					app.Logger.Debugf("heartbeat: client not ready: %v", err)
					continue
				}
			}
			tickCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			resp, err := client.Heartbeat(tickCtx)
			cancel()
			if err != nil {
				app.Logger.Warnf("heartbeat: report failed: %v", err)
				_ = client.Close()
				client = nil
				continue
			}
			app.Logger.Debug("heartbeat: reported",
				slog.String("serial", resp.Serial),
				slog.Time("received_at", resp.ReceivedAt))
		}
	}
}

// certSigner pairs a TPM-backed signing operation with the public key
// taken from the presented certificate, so crypto/tls can negotiate
// signature schemes even when the TPM attributes carry no public bytes.
type certSigner struct {
	crypto.Signer
	pub crypto.PublicKey
}

// Public returns the certificate's public key.
func (s certSigner) Public() crypto.PublicKey {
	return s.pub
}

// idevidSigner is the TLS client key of the node's TPM-resident IDevID,
// reporting idevidPub as its public half. Heartbeat and the diskless
// per-boot fetch and delivery all authenticate with it.
func (app *App) idevidSigner(idevidPub crypto.PublicKey) (crypto.Signer, error) {
	return app.idevidSignerFor(app.TPMConfig.IDevID, idevidPub)
}

// idevidSignerFor is idevidSigner for the IDevID key that idevid describes.
func (app *App) idevidSignerFor(idevid *xkmssdk.IDevIDConfig, idevidPub crypto.PublicKey) (crypto.Signer, error) {
	// Build the IDevID key attributes from the platform configuration —
	// the same constructor the enrollment flow signs with. The TPM's
	// steady-state IDevIDAttributes() accessor rebuilds attributes from
	// the persistent handle alone and cannot sign (observed live:
	// "invalid parent key attributes", then a blob lookup for a
	// TPM-persistent key).
	if app.TPM == nil || idevid == nil || app.PlatformKS == nil {
		return nil, provisioning.ErrMissingCertificate
	}
	if idevidPub == nil {
		return nil, ErrIDevIDPublicKeyMissing{}
	}
	// Retained as a precondition though the digest is no longer passed to
	// the attribute builder (go-xkms #355): a TPM that cannot produce it
	// cannot satisfy the IDevID key's policy either.
	// The TPM reads its PCR settings from the live configuration for it.
	var policyErr error
	config.ReadLive(func() { _, policyErr = app.TPM.PlatformPolicyDigest() })
	if policyErr != nil {
		return nil, &WrappedError{Msg: "IDevID: platform policy digest unavailable", Err: policyErr}
	}
	idevidAttrs, err := xkmssdk.IDevIDAttributesFromConfig(*idevid)
	if err != nil {
		return nil, &WrappedError{Msg: "IDevID: key attributes unavailable", Err: err}
	}
	// The TLS client cert's signer MUST report the certificate's public
	// key: TPMSigner resolves its key from TPMAttributes and returns nil
	// when those bytes are absent (the steady-state shape on enrolled
	// nodes), and a nil Public() makes crypto/tls silently present NO
	// client certificate — observed live as 401 "client certificate
	// required" from the control plane. The caller supplies the public
	// half: the IDevID certificate's key, or the key read from its
	// persistent handle before the certificate is known.
	tpmSigner, err := platform.NewTPMSigner(app.TPM, idevidAttrs, app.PlatformKS.Backend())
	if err != nil {
		return nil, err
	}
	return certSigner{Signer: tpmSigner, pub: idevidPub}, nil
}

// newIDevIDClient builds the control-plane client a device uses for the calls
// that need its identity — activation and the heartbeat: mTLS with the IDevID
// certificate, signed in the TPM by the IDevID key. caPool verifies the
// server.
func (app *App) newIDevIDClient(
	serverURL string,
	idevidCert *x509.Certificate,
	caPool *x509.CertPool,
) (*provisioning.Client, error) {
	return app.newIDevIDClientFor(app.TPMConfig.IDevID, serverURL, idevidCert, caPool)
}

// newIDevIDClientFor is newIDevIDClient for the IDevID key that idevid
// describes.
func (app *App) newIDevIDClientFor(
	idevid *xkmssdk.IDevIDConfig,
	serverURL string,
	idevidCert *x509.Certificate,
	caPool *x509.CertPool,
) (*provisioning.Client, error) {
	tpmSigner, err := app.idevidSignerFor(idevid, idevidCert.PublicKey)
	if err != nil {
		return nil, err
	}
	return provisioning.NewClient(&provisioning.ClientConfig{
		ServerURL:   serverURL,
		Certificate: idevidCert,
		PrivateKey:  tpmSigner,
		CACertPool:  caPool,
		Timeout:     30 * time.Second,
	}, app.Logger)
}

// heartbeatServerPool resolves the CA pool for verifying the control
// plane's server certificate: the local platform CA store when it can
// chain the node's IDevID issuer, otherwise the operating-system trust
// store — the installer bakes the control plane's root there so the
// first ACME connection can verify TLS, and the gatewayd control-plane
// reporter documents the same fallback order. Verification itself is
// never skipped.
func (app *App) heartbeatServerPool(clientCert *x509.Certificate) (*x509.CertPool, error) {
	if ca := app.CurrentCA(); ca != nil {
		if rootCert, err := ca.RootCertificate(clientCert); err == nil {
			if caPool, poolErr := ca.TrustedRootCertPool(rootCert); poolErr == nil {
				return caPool, nil
			}
		}
	}
	caPool, err := x509.SystemCertPool()
	if err != nil {
		return nil, &WrappedError{Msg: "heartbeat: no CA pool available for server verification", Err: err}
	}
	app.Logger.Debug("heartbeat: platform CA store cannot chain the IDevID issuer; using the OS trust store")
	return caPool, nil
}

// idevidCertificateOf reads the certificate of the IDevID that idevid
// describes: from the NV index it names, or from the certificate store when it
// names none. TPM.IDevIDCertificate does the same for the live settings, which a
// reload can change to those of another identity.
func (app *App) idevidCertificateOf(idevid *xkmssdk.IDevIDConfig) (*x509.Certificate, error) {
	if idevid == nil {
		return nil, provisioning.ErrMissingCertificate
	}
	if idevid.CertHandle != 0 {
		der, err := app.TPM.NVRead(&xkmssdk.KeyAttributes{
			TPMAttributes: &xkmssdk.TPMAttributes{Handle: tpm2.TPMHandle(idevid.CertHandle)},
		}, 0)
		if err != nil {
			return nil, err
		}
		return x509.ParseCertificate(der)
	}
	if app.TPMCertStore == nil {
		return nil, ErrTPMCertStoreNotConfigured
	}
	attrs, err := xkmssdk.IDevIDAttributesFromConfig(*idevid)
	if err != nil {
		return nil, err
	}
	if attrs.Password != nil {
		defer attrs.Password.Clear()
	}
	return app.TPMCertStore.Get(attrs)
}

// newHeartbeatClient assembles the mTLS provisioning client: a
// file-based identity when the section configures one, otherwise the
// node's TPM-backed IDevID, mirroring FetchProfileAndActivate.
func (app *App) newHeartbeatClient(settings heartbeatSettings, serverURL string) (*provisioning.Client, error) {
	if settings.CertFile != "" || settings.KeyFile != "" {
		return app.newFileHeartbeatClient(settings.HeartbeatConfig, serverURL)
	}
	if app.TPM == nil || app.CurrentCA() == nil || app.PlatformKS == nil {
		return nil, provisioning.ErrMissingCertificate
	}
	idevidCert, err := app.idevidCertificateOf(settings.idevid)
	if err != nil {
		return nil, &WrappedError{Msg: "heartbeat: IDevID certificate unavailable", Err: err}
	}
	caPool, err := app.heartbeatServerPool(idevidCert)
	if err != nil {
		return nil, err
	}
	return app.newIDevIDClientFor(settings.idevid, serverURL, idevidCert, caPool)
}

// newFileHeartbeatClient builds the reporter's mTLS client from the
// configured certificate/key files. Both must be set — a half-configured
// identity fails closed rather than silently falling back to the TPM.
func (app *App) newFileHeartbeatClient(cfg HeartbeatConfig, serverURL string) (*provisioning.Client, error) {
	if cfg.CertFile == "" || cfg.KeyFile == "" {
		return nil, ErrHeartbeatIdentityIncomplete{CertFile: cfg.CertFile, KeyFile: cfg.KeyFile}
	}
	keyPair, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, &WrappedError{Msg: "heartbeat: failed to load client identity", Err: err}
	}
	leaf, err := x509.ParseCertificate(keyPair.Certificate[0])
	if err != nil {
		return nil, &WrappedError{Msg: "heartbeat: failed to parse client certificate", Err: err}
	}
	var caPool *x509.CertPool
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, &WrappedError{Msg: "heartbeat: failed to read CA bundle", Err: err}
		}
		caPool = x509.NewCertPool()
		if !caPool.AppendCertsFromPEM(pem) {
			return nil, ErrHeartbeatCABundleInvalid{Path: cfg.CAFile}
		}
	} else {
		// Documented resolution order: ca-file → platform CA store → OS
		// trust store. heartbeatServerPool implements the latter two.
		var poolErr error
		caPool, poolErr = app.heartbeatServerPool(leaf)
		if poolErr != nil {
			return nil, poolErr
		}
	}
	return provisioning.NewClient(&provisioning.ClientConfig{
		ServerURL:      serverURL,
		Certificate:    leaf,
		PrivateKey:     keyPair.PrivateKey,
		CACertPool:     caPool,
		TLSCertificate: &keyPair,
		Timeout:        30 * time.Second,
	}, app.Logger)
}
