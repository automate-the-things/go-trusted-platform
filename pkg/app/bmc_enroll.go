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
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	bmccredentials "github.com/jeremyhahn/go-trusted-platform/pkg/bmc/credentials"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/trust"
)

// BMCEnrollOptions carries per-call overrides for the enrollment ceremony.
// Each field is a pointer: a nil pointer means "use the value from the
// profile's bmc.Enrollment config, or DefaultEnrollmentConfig if that is
// also nil". A non-nil pointer overrides the profile default.
type BMCEnrollOptions struct {
	// ReplaceCertificate overrides bmc.EnrollmentConfig.ReplaceCertificate.
	ReplaceCertificate *bool

	// RotatePassword overrides bmc.EnrollmentConfig.RotatePassword.
	RotatePassword *bool

	// DNSRegister overrides bmc.EnrollmentConfig.DNSRegister.
	DNSRegister *bool

	// DANEPublish overrides bmc.EnrollmentConfig.DANEPublish.
	DANEPublish *bool

	// DeviceID names the device the enrollment is stamped on. Zero means
	// the device already enrolled at the profile's controller (a
	// re-enrollment); with none the enrollment is refused.
	DeviceID uint64
}

// ErrBMCEnrollNoDevice is returned when an enrollment names no device and
// no device is enrolled at the profile's BMC host.
type ErrBMCEnrollNoDevice struct {
	Host string
}

func (e ErrBMCEnrollNoDevice) Error() string {
	return fmt.Sprintf("bmc enroll: no device named and none enrolled at BMC host %q; name the device to enroll", e.Host)
}

// BMCCallerPrecondition marks the error as the caller's precondition (no
// device is enrolled at the BMC host), not a server fault, so a transport
// that cannot import this package answers it as a conflict.
func (e ErrBMCEnrollNoDevice) BMCCallerPrecondition() bool { return true }

// resolveEnrollDevice returns the device a BMC enrollment is stamped on:
// the one deviceID names, or with zero the device enrolled at the
// controller at host and port. The enroll routes carry a BMC profile ID,
// which never selects a device.
func resolveEnrollDevice(
	ctx context.Context,
	load func(ctx context.Context, id uint64) (*entities.Device, error),
	controllers bmcControllers,
	deviceID uint64,
	host string,
	port int,
) (*entities.Device, error) {
	if deviceID != 0 {
		dev, err := load(ctx, deviceID)
		if err != nil {
			return nil, ErrBMCEnrollDeviceLoad{DeviceID: deviceID, Cause: err}
		}
		if dev == nil {
			return nil, ErrBMCEnrollDeviceLoad{DeviceID: deviceID, Cause: fmt.Errorf("device not found: %w", datastore.ErrRecordNotFound)}
		}
		// A device already enrolled at another controller is refused: the
		// stamp would silently move its enrollment to this one. An
		// enrollment with no port is taken for the named controller's.
		if e := dev.BMCEnrollment; e != nil && e.Host != "" {
			if e.Host != host {
				return nil, bmc.ErrEnrollDeviceHostMismatch{DeviceID: deviceID, EnrolledHost: e.Host, Host: host}
			}
			if enrolled := bmcEnrolledPort(e); enrolled != 0 && enrolled != port {
				return nil, bmc.ErrEnrollDeviceHostMismatch{
					DeviceID:     deviceID,
					EnrolledHost: net.JoinHostPort(e.Host, bmcPortName(enrolled)),
					Host:         net.JoinHostPort(host, bmcPortName(port)),
				}
			}
		}
		return dev, nil
	}
	dev, err := controllers.enrolledDevice(ctx, host, port)
	if err != nil {
		return nil, err
	}
	if dev == nil {
		return nil, ErrBMCEnrollNoDevice{Host: host}
	}
	return dev, nil
}

// BMCEnrollStep records the outcome of a single ceremony step.
type BMCEnrollStep struct {
	// Name is a short identifier for the step (e.g. "trust", "factory-cert").
	Name string

	// OK is true when the step completed successfully or was intentionally
	// skipped.
	OK bool

	// Detail is a human-readable message (success detail, skip reason, or
	// error summary). Never contains secret material.
	Detail string
}

// BMCFactoryCertMeta holds auditable metadata from the factory TLS
// certificate that existed on the BMC at enrollment time. No secret
// material is included.
type BMCFactoryCertMeta struct {
	// Subject is the certificate's Subject distinguished name.
	Subject string
	// Issuer is the certificate's Issuer distinguished name.
	Issuer string
	// SerialNumber is the certificate serial in decimal string form.
	SerialNumber string
	// NotBefore is the certificate's validity start.
	NotBefore time.Time
	// NotAfter is the certificate's validity end.
	NotAfter time.Time
	// SPKISHA256 is the hex-encoded SHA-256 of the SPKI block.
	SPKISHA256 string
	// SHA256 is the hex-encoded SHA-256 of the entire certificate DER.
	SHA256 string
	// CapturedAt is when the metadata was collected.
	CapturedAt time.Time
}

// BMCEnrollResult is the full outcome of a BMC enrollment ceremony.
type BMCEnrollResult struct {
	// DeviceID is the platform device entity ID.
	DeviceID uint64

	// Endpoint is the host:port used for the Redfish/HTTPS connection.
	Endpoint string

	// Hostname is the bare hostname of the BMC address (no port).
	Hostname string

	// DNSName is the FQDN registered in internal DNS, e.g. "node-01-bmc.internal.".
	// Empty when dns-register was skipped.
	DNSName string

	// PinSPKISHA256 is the hex-encoded SHA-256 of the pinned SPKI of the
	// BMC's effective TLS leaf certificate after the ceremony. This is the
	// factory cert's SPKI when replace-certificate is false, or the new
	// platform cert's SPKI when replace-certificate is true.
	PinSPKISHA256 string

	// FactoryCertPEM holds the factory TLS certificate PEM for client-side
	// storage. Never written to disk server-side.
	FactoryCertPEM []byte

	// FactoryCertMeta holds auditable metadata from the factory certificate.
	FactoryCertMeta BMCFactoryCertMeta

	// NewCertPEM holds the platform-issued leaf certificate PEM when
	// replace-certificate ran successfully. Empty otherwise.
	NewCertPEM []byte

	// CACertPEM holds the issuing CA certificate PEM when replace-certificate
	// ran successfully. Empty otherwise.
	CACertPEM []byte

	// Steps records the ordered ceremony steps and their outcomes.
	Steps []BMCEnrollStep
}

// enrollCore bundles all dependencies for the enrollment ceremony into a
// testable unit. App.EnrollBMC binds these from app state; tests inject fakes.
type enrollCore struct {
	// resolver provides TLSConfig for the BMC class.
	resolver trust.Resolver

	// certFetcher fetches the BMC's current web certificate. Typically
	// *bmc.AutoCertManager. May be nil — the factory-cert step is skipped when nil.
	certFetcher interface {
		GetWebCertificate(ctx context.Context) (*x509.Certificate, error)
		Close() error
	}

	// certIssuer issues and deploys a new platform certificate. Returns the
	// leaf, its DER PEM, the issuing CA PEM, and an error. May be nil.
	certIssuer func(ctx context.Context) (*x509.Certificate, []byte, []byte, error)

	// pinUpdater persists an updated TOFU pin for the BMC endpoint.
	// host and port are the BMC address components; spkiPin is the new pin.
	pinUpdater func(ctx context.Context, host string, port int, spkiPin string, certFP string) error

	// credStore persists BMC credentials. May be nil when no SDK client is
	// available, in which case the credentials step is skipped.
	credStore bmc.CredentialStore

	// credName is the name the BMC's account is stored under:
	// bmc.ConfigCredentialName of its config. Set with credStore.
	credName string

	// ipmiPort is true when the BMC is an IPMI service on a UDP port of its
	// own, which the enrollment records with the port.
	ipmiPort bool

	// initialCreds returns a new copy of the profile's account on each call,
	// with the controller it is stored for as the owner,
	// or nil when the profile has no password. May be nil. The credentials
	// step stores it when the credential store holds no record for the BMC.
	initialCreds func() *bmc.Credentials

	// dnsRegister registers an A record for the BMC host in the internal DNS
	// zone and returns the FQDN that was registered. May be nil when DNS is
	// disabled.
	dnsRegister func(ctx context.Context, hostname, address, zoneName string) (string, error)

	// danePublish publishes DANE TLSA records for the BMC's certificate.
	// May be nil when DANE is disabled.
	danePublish func(ctx context.Context, leaf, ca *x509.Certificate, dnsName string, port uint16, zoneName string) error

	// deviceLoader loads a Device entity by ID.
	deviceLoader func(ctx context.Context, id uint64) (*entities.Device, error)

	// deviceSaver persists a Device entity.
	deviceSaver func(ctx context.Context, d *entities.Device) error
}

// resolverTLSProvider adapts a trust.Resolver into a bmc.TLSProvider for
// a specific trust class. The returned TLSProvider is safe for concurrent use.
type resolverTLSProvider struct {
	resolver trust.Resolver
	class    trust.Class
}

// TLSConfig implements bmc.TLSProvider.
func (p *resolverTLSProvider) TLSConfig(ctx context.Context, endpoint string) (*tls.Config, error) {
	return p.resolver.TLSConfig(ctx, p.class, endpoint)
}

// compile-time check.
var _ bmc.TLSProvider = (*resolverTLSProvider)(nil)

// TrustResolver returns the platform trust Resolver, building it lazily from
// TrustConfig on the first call. Returns nil when TrustConfig is nil or
// resolver construction fails — callers should check for nil and gate
// trust-dependent operations accordingly.
func (app *App) TrustResolver() trust.Resolver {
	r, err := app.buildTrustResolver()
	if err != nil {
		app.Logger.Warn("TrustResolver: failed to build trust resolver", "error", err)
		return nil
	}
	return r
}

// buildTrustResolver returns the cached trust Resolver or builds and caches
// it. It returns nil and no error when TrustConfig is nil.
func (app *App) buildTrustResolver() (trust.Resolver, error) {
	if app.trustResolver != nil {
		return app.trustResolver, nil
	}
	if app.TrustConfig == nil {
		return nil, nil
	}
	resolverOpts := app.buildTOFUResolverOpts()
	r, err := trust.NewResolver(app.TrustConfig, app.Logger, resolverOpts...)
	if err != nil {
		return nil, err
	}
	app.trustResolver = r
	return r, nil
}

// enrollmentTrustResolver returns the trust Resolver the BMC ceremonies need.
// Its error tells a missing trust configuration from one that is present and
// cannot be used.
func (app *App) enrollmentTrustResolver() (trust.Resolver, error) {
	r, err := app.buildTrustResolver()
	if err != nil {
		return nil, bmcTrustResolverError{cause: err}
	}
	if r == nil {
		return nil, ErrBMCEnrollNoTrustResolver{}
	}
	return r, nil
}

// BMCTLSProvider returns a bmc.TLSProvider that produces a *tls.Config
// anchored by the BMC class trust chain. The provider is backed by the
// platform's lazily-built trust Resolver. Returns nil when no trust resolver
// is available.
func (app *App) BMCTLSProvider() bmc.TLSProvider {
	r := app.TrustResolver()
	if r == nil {
		return nil
	}
	return &resolverTLSProvider{resolver: r, class: trust.ClassBMC}
}

// EnrollBMC performs the BMC enrollment ceremony for the device identified by
// deviceID. The ceremony orchestrates trust establishment, factory certificate
// capture, optional credential persistence, optional certificate replacement,
// optional DNS registration, optional DANE TLSA publication, and finally
// stamping the Device entity with the enrollment record.
//
// Idempotency: if the device already has a BMCEnrollment with a PinSPKISHA256
// that still matches the BMC's current cert's SPKI, EnrollBMC short-circuits
// certificate replacement and skips all downstream steps that depend on it
// (but still re-runs trust, credentials, DNS, and DANE if their respective
// flags are set). Operators can force a full re-enrollment by passing
// ReplaceCertificate: boolPtr(true) explicitly.
//
// The bmcCfg.TLS field is set to a resolver-backed TLSProvider before any
// connection is made; callers do not need to pre-populate it.
func (app *App) EnrollBMC(ctx context.Context, deviceID uint64, bmcCfg *bmc.Config, opts *BMCEnrollOptions) (*BMCEnrollResult, error) {
	if bmcCfg == nil {
		return nil, bmc.ErrNilConfig{}
	}

	resolver, err := app.enrollmentTrustResolver()
	if err != nil {
		return nil, err
	}

	// deviceID is the BMC profile ID the REST and gRPC routes carry. The
	// device to stamp is resolved before the BMC is touched, so an
	// enrollment with no device to record it is refused up front.
	var optDeviceID uint64
	if opts != nil {
		optDeviceID = opts.DeviceID
	}
	port := bmcControllerPort(bmcCfg)
	dev, err := resolveEnrollDevice(ctx, app.loadDeviceForEnroll, app.bmcControllers(), optDeviceID, bmcCfg.Address, port)
	if err != nil {
		return nil, err
	}
	deviceID = dev.ID

	// Wire the resolver-backed TLS provider onto the config so all
	// BMC connections during enrollment use the class-BMC trust chain.
	bmcCfg.TLS = &resolverTLSProvider{resolver: resolver, class: trust.ClassBMC}

	// Build the effective enrollment flags (profile defaults + call overrides).
	effective := effectiveEnrollmentOpts(bmcCfg, opts)

	// Derive host and HTTPS endpoint.
	host := bmcCfg.Address
	endpoint := bmc.HTTPSEndpoint(bmcCfg)

	// Wire credential store from the platform's SecretsService.
	credStore := app.BMCCredentialStore()

	// Determine internal zone name for DNS registration.
	internalZone := ""
	if app.DNSConfig != nil && app.DNSConfig.InternalServer != nil {
		internalZone = app.DNSConfig.InternalServer.Zone.Name
	}

	// Build the cert-replace closure that calls the existing
	// issueBMCCertificateCore pipeline.
	var localCA LocalCAIssuer
	if ca := app.CurrentCA(); ca != nil {
		localCA = ca
	}

	core := &enrollCore{
		resolver: resolver,
		pinUpdater: func(ctx context.Context, host string, port int, spkiPin string, certFP string) error {
			return app.updateTOFUPin(ctx, host, port, spkiPin, certFP)
		},
		credStore: credStore,
		credName:  bmc.ConfigCredentialName(bmcCfg),
		ipmiPort:  bmc.IPMIOnOwnPort(bmcCfg),
		initialCreds: func() *bmc.Credentials {
			if bmcCfg.Password == "" {
				return nil
			}
			creds := bmc.NewCredentialsFromStrings(bmcCfg.Username, bmcCfg.Password)
			creds.Controller = net.JoinHostPort(host, bmcPortName(port))
			return creds
		},
		// Re-read the resolved device at stamp time so the stamp lands on
		// its current record.
		deviceLoader: func(ctx context.Context, _ uint64) (*entities.Device, error) {
			return app.loadDeviceForEnroll(ctx, dev.ID)
		},
		deviceSaver: app.saveDeviceForEnroll,
	}

	// Wire AutoCertManager as the factory-cert fetcher when Certificate config
	// is present (it provides GetWebCertificate via live TLS handshake).
	// Also wire the cert-replace issuer — both require a Certificate config.
	// When Certificate is nil the replace-certificate step is skipped gracefully
	// because certIssuer remains nil (step 4 checks core.certIssuer == nil).
	if bmcCfg.Certificate != nil {
		mgr, err := bmc.NewAutoCertManager(bmcCfg, bmc.CertBackendAuto, app.Logger.Slog())
		if err != nil {
			// Refused before the account is stored and a certificate issued.
			return nil, err
		}
		core.certFetcher = mgr
		localCARef := localCA
		core.certIssuer = func(ctx context.Context) (*x509.Certificate, []byte, []byte, error) {
			issueOpts := issueBMCCertificateOptions{
				LocalCAIssuer: localCARef,
				Hostmaster:    app.Hostmaster,
				Logger:        app.Logger.Slog(),
			}
			if app.ACMEClient != nil {
				issueOpts.ACMEIssuer = app.ACMEClient
			}
			if app.DNSService != nil {
				issueOpts.DNSUpdater = app.DNSService
			}
			target, err := issueBMCCertificateCore(ctx, fmt.Sprintf("%d", deviceID), bmcCfg, issueOpts)
			if err != nil {
				return nil, nil, nil, err
			}
			newLeaf, err := target.Current(ctx)
			if err != nil {
				return nil, nil, nil, err
			}
			leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: newLeaf.Raw})

			// Fetch the issuing CA cert for chain verification and DANE.
			caPEM := app.bmcIssuerCAPEM()
			return newLeaf, leafPEM, caPEM, nil
		}
	}

	// Wire DNS registration when enabled and zone is available.
	if effective.DNSRegister && internalZone != "" && app.DNSService != nil {
		core.dnsRegister = func(ctx context.Context, hostname, address, zoneName string) (string, error) {
			fqdn := hostname + "-bmc." + zoneName
			if !strings.HasSuffix(fqdn, ".") {
				fqdn += "."
			}
			if _, err := app.DNSService.Register(ctx, fqdn, address); err != nil {
				return "", err
			}
			return fqdn, nil
		}
	}

	// Wire DANE publication when enabled, DANE config exists, and DNS is available.
	if effective.DANEPublish &&
		app.DNSConfig != nil &&
		app.DNSConfig.DANE != nil &&
		app.DNSConfig.DANE.Enabled &&
		app.DNSService != nil {
		dp := app.ensureDANEPublisher()
		core.danePublish = func(ctx context.Context, leaf, ca *x509.Certificate, dnsName string, port uint16, zoneName string) error {
			// Strip trailing dot — DANEPublisher expects bare hostname.
			hn := strings.TrimSuffix(dnsName, ".")
			return dp.PublishForCertificate(ctx, leaf, ca, hn, port, zoneName)
		}
	}

	return runEnrollCore(ctx, deviceID, host, endpoint, internalZone, effective, core)
}

// BMCCredentialStore returns the store of BMC accounts kept in the
// platform's secrets service, the store enrollment writes and the daemon's
// profile operations read. BMC accounts belong to the platform, not to a
// tenant: every call runs in the system tenant, whoever the caller is, and
// the transports check the caller's bmc: scope first (docs/bmc/api.md
// section 8). An account that can belong to another controller at the same
// address is refused (see ownedCredentialStore). It returns an untyped nil
// when the App has no secrets service, so a caller's nil check holds.
func (app *App) BMCCredentialStore() bmc.CredentialStore {
	svc := app.platformSecrets()
	if svc == nil {
		return nil
	}
	cs, err := bmccredentials.NewQuicBaaSStore(svc)
	if err != nil {
		return nil
	}
	return &ownedCredentialStore{CredentialStore: cs, controllers: app.bmcControllers()}
}

// bmcIssuerCAPEM returns the PEM of the platform CA certificate that issues
// BMC leaves (the intermediate, or the root when there is none), or nil when
// no CA is published. It runs while InitCA may publish the CA, so it reads
// the CA once through CurrentCA.
func (app *App) bmcIssuerCAPEM() []byte {
	ca := app.CurrentCA()
	if ca == nil {
		return nil
	}
	issuer, err := ca.TrustedIntermediate()
	if err != nil || issuer == nil {
		issuer, _ = ca.TrustedRoot()
	}
	if issuer == nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.Raw})
}

// runEnrollCore executes the ordered enrollment ceremony steps using the
// narrow interfaces in core. It is the testable inner function; App.EnrollBMC
// binds concrete implementations.
func runEnrollCore(
	ctx context.Context,
	deviceID uint64,
	host, endpoint, internalZone string,
	effective enrollmentFlags,
	core *enrollCore,
) (*BMCEnrollResult, error) {

	result := &BMCEnrollResult{
		DeviceID: deviceID,
		Endpoint: endpoint,
		Hostname: host,
	}

	// ----------------------------------------------------------------
	// Step 1: trust — obtain TLSConfig via the resolver.
	// ----------------------------------------------------------------
	tlsCfg, err := core.resolver.TLSConfig(ctx, trust.ClassBMC, endpoint)
	if err != nil {
		result.Steps = append(result.Steps, BMCEnrollStep{
			Name:   "trust",
			OK:     false,
			Detail: err.Error(),
		})
		return result, err
	}
	// tlsCfg is used implicitly via bmcCfg.TLS set by EnrollBMC.
	_ = tlsCfg
	result.Steps = append(result.Steps, BMCEnrollStep{
		Name:   "trust",
		OK:     true,
		Detail: "TLS trust established via class-bmc resolver",
	})

	// ----------------------------------------------------------------
	// Step 2: factory-cert — capture the current BMC web certificate.
	// ----------------------------------------------------------------
	if core.certFetcher == nil {
		result.Steps = append(result.Steps, BMCEnrollStep{
			Name:   "factory-cert",
			OK:     true,
			Detail: "skipped (no cert fetcher available)",
		})
	} else {
		factoryCert, fetchErr := core.certFetcher.GetWebCertificate(ctx)
		_ = core.certFetcher.Close()
		if fetchErr != nil {
			result.Steps = append(result.Steps, BMCEnrollStep{
				Name:   "factory-cert",
				OK:     false,
				Detail: fetchErr.Error(),
			})
			return result, ErrBMCEnrollFactoryCert{DeviceID: deviceID, Cause: fetchErr}
		}
		factoryPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: factoryCert.Raw})
		spki := certSPKISHA256(factoryCert)
		certFP := certDERSHA256(factoryCert)
		result.FactoryCertPEM = factoryPEM
		result.PinSPKISHA256 = spki
		result.FactoryCertMeta = BMCFactoryCertMeta{
			Subject:      factoryCert.Subject.String(),
			Issuer:       factoryCert.Issuer.String(),
			SerialNumber: factoryCert.SerialNumber.String(),
			NotBefore:    factoryCert.NotBefore,
			NotAfter:     factoryCert.NotAfter,
			SPKISHA256:   spki,
			SHA256:       certFP,
			CapturedAt:   time.Now().UTC(),
		}
		result.Steps = append(result.Steps, BMCEnrollStep{
			Name:   "factory-cert",
			OK:     true,
			Detail: fmt.Sprintf("captured factory cert: subject=%s spki=%s", factoryCert.Subject.CommonName, spki),
		})
	}

	// ----------------------------------------------------------------
	// Step 3: credentials — persist to CredentialStore.
	// ----------------------------------------------------------------
	if core.credStore == nil {
		result.Steps = append(result.Steps, BMCEnrollStep{
			Name:   "credentials",
			OK:     true,
			Detail: "skipped (no credential store available)",
		})
	} else {
		credDetail, credErr := enrollCredentials(ctx, core.credName, core)
		if credErr != nil {
			result.Steps = append(result.Steps, BMCEnrollStep{
				Name:   "credentials",
				OK:     false,
				Detail: credErr.Error(),
			})
			return result, ErrBMCEnrollCredStore{DeviceID: deviceID, Cause: credErr}
		}
		result.Steps = append(result.Steps, BMCEnrollStep{
			Name:   "credentials",
			OK:     true,
			Detail: credDetail,
		})
	}

	// ----------------------------------------------------------------
	// Step 4: replace-certificate (default on).
	// ----------------------------------------------------------------
	var newLeafCert *x509.Certificate
	if !effective.ReplaceCertificate || core.certIssuer == nil {
		reason := "skipped (replace-certificate disabled)"
		if core.certIssuer == nil {
			reason = "skipped (no cert issuer configured)"
		}
		result.Steps = append(result.Steps, BMCEnrollStep{
			Name:   "replace-certificate",
			OK:     true,
			Detail: reason,
		})
	} else {
		leaf, leafPEM, caPEM, issueErr := core.certIssuer(ctx)
		if issueErr != nil {
			result.Steps = append(result.Steps, BMCEnrollStep{
				Name:   "replace-certificate",
				OK:     false,
				Detail: issueErr.Error(),
			})
			return result, ErrBMCEnrollFactoryCert{DeviceID: deviceID, Cause: issueErr}
		}
		newLeafCert = leaf
		result.NewCertPEM = leafPEM
		result.CACertPEM = caPEM

		// Update the pinned SPKI to the new certificate.
		newSPKI := certSPKISHA256(leaf)
		result.PinSPKISHA256 = newSPKI

		// Update the TOFU pin store so future connections verify the new cert.
		pinDetail := fmt.Sprintf("cert replaced: spki=%s", newSPKI)
		if core.pinUpdater != nil {
			if pinErr := core.pinUpdater(ctx, host, int(bmcTrustPort(endpoint)), newSPKI, certDERSHA256(leaf)); pinErr != nil {
				// Non-fatal: the resolver will reacquire via TOFU on the next
				// connection. Log as detail rather than failing the ceremony.
				pinDetail = fmt.Sprintf("cert replaced but TOFU pin update failed (non-fatal): %v", pinErr)
			} else {
				pinDetail = fmt.Sprintf("cert replaced and TOFU pin updated: spki=%s", newSPKI)
			}
		}
		result.Steps = append(result.Steps, BMCEnrollStep{
			Name:   "replace-certificate",
			OK:     true,
			Detail: pinDetail,
		})
	}

	// ----------------------------------------------------------------
	// Step 5: dns-register.
	// ----------------------------------------------------------------
	if !effective.DNSRegister || core.dnsRegister == nil {
		reason := "skipped (dns-register disabled)"
		if core.dnsRegister == nil && effective.DNSRegister {
			if internalZone == "" {
				reason = "skipped (no internal DNS zone configured)"
			} else {
				reason = "skipped (DNS service unavailable)"
			}
		}
		result.Steps = append(result.Steps, BMCEnrollStep{
			Name:   "dns-register",
			OK:     true,
			Detail: reason,
		})
	} else {
		if internalZone == "" {
			result.Steps = append(result.Steps, BMCEnrollStep{
				Name:   "dns-register",
				OK:     false,
				Detail: "dns-register enabled but internal zone is not configured",
			})
			return result, ErrBMCEnrollNoInternalZone{DeviceID: deviceID}
		}
		dnsName, regErr := core.dnsRegister(ctx, bmcDNSLabel(host), host, internalZone)
		if regErr != nil {
			result.Steps = append(result.Steps, BMCEnrollStep{
				Name:   "dns-register",
				OK:     false,
				Detail: regErr.Error(),
			})
			return result, bmcDNSRegisterError{deviceID: deviceID, host: host, cause: regErr}
		}
		result.DNSName = dnsName
		result.Steps = append(result.Steps, BMCEnrollStep{
			Name:   "dns-register",
			OK:     true,
			Detail: fmt.Sprintf("A record created: %s -> %s", dnsName, host),
		})
	}

	// ----------------------------------------------------------------
	// Step 6: dane-publish.
	// ----------------------------------------------------------------
	tlsaPublished := false
	switch {
	case !effective.DANEPublish || core.danePublish == nil:
		reason := "skipped (dane-publish disabled)"
		if core.danePublish == nil && effective.DANEPublish {
			reason = "skipped (DANE or DNS service unavailable)"
		}
		result.Steps = append(result.Steps, BMCEnrollStep{
			Name:   "dane-publish",
			OK:     true,
			Detail: reason,
		})
	case len(result.NewCertPEM) == 0:
		// No platform cert available (replacement was skipped); cannot publish.
		result.Steps = append(result.Steps, BMCEnrollStep{
			Name:   "dane-publish",
			OK:     true,
			Detail: "skipped (no platform-issued cert; run with replace-certificate=true first)",
		})
	default:
		// Parse CA from PEM.
		var caCert *x509.Certificate
		if len(result.CACertPEM) > 0 {
			caCert, _ = parsePEMCert(result.CACertPEM)
		}
		if newLeafCert == nil {
			newLeafCert, _ = parsePEMCert(result.NewCertPEM)
		}
		daneErr := core.danePublish(ctx, newLeafCert, caCert, result.DNSName, bmcTrustPort(endpoint), internalZone)
		if daneErr != nil {
			result.Steps = append(result.Steps, BMCEnrollStep{
				Name:   "dane-publish",
				OK:     false,
				Detail: daneErr.Error(),
			})
			// DANE publication failure is non-fatal per spec: the cert is
			// already deployed; TLSA records can be published in a follow-up.
		} else {
			tlsaPublished = true
			result.Steps = append(result.Steps, BMCEnrollStep{
				Name:   "dane-publish",
				OK:     true,
				Detail: fmt.Sprintf("TLSA records published for %s", result.DNSName),
			})
		}
	}

	// ----------------------------------------------------------------
	// Step 7: device-stamp — update the Device entity.
	// ----------------------------------------------------------------
	dev, loadErr := core.deviceLoader(ctx, deviceID)
	if loadErr != nil {
		result.Steps = append(result.Steps, BMCEnrollStep{
			Name:   "device-stamp",
			OK:     false,
			Detail: loadErr.Error(),
		})
		return result, ErrBMCEnrollDeviceLoad{DeviceID: deviceID, Cause: loadErr}
	}

	dev.BMCEnrollment = nextBMCEnrollment(dev.BMCEnrollment, result, newLeafCert, tlsaPublished)
	dev.BMCEnrollment.IPMIPort = core.ipmiPort
	dev.UpdatedAt = time.Now().UTC()

	if saveErr := core.deviceSaver(ctx, dev); saveErr != nil {
		result.Steps = append(result.Steps, BMCEnrollStep{
			Name:   "device-stamp",
			OK:     false,
			Detail: saveErr.Error(),
		})
		return result, ErrBMCEnrollDeviceSave{DeviceID: deviceID, Cause: saveErr}
	}

	result.Steps = append(result.Steps, BMCEnrollStep{
		Name:   "device-stamp",
		OK:     true,
		Detail: fmt.Sprintf("Device %d BMCEnrollment stamped", deviceID),
	})

	return result, nil
}

// bmcDNSLabel returns the BMC address as one DNS label: dots and colons
// become hyphens. An address used as it is, 192.0.2.10 for example, adds
// labels to the record name, and DNS registration takes the last of them for
// a zone of its own.
func bmcDNSLabel(host string) string {
	return strings.NewReplacer(".", "-", ":", "-").Replace(host)
}

// enrollmentFlags is the resolved boolean set after merging profile defaults
// and per-call BMCEnrollOptions overrides.
type enrollmentFlags struct {
	ReplaceCertificate bool
	RotatePassword     bool
	DNSRegister        bool
	DANEPublish        bool
}

// effectiveEnrollmentOpts merges the bmc.Config enrollment defaults with any
// per-call overrides supplied via opts.
func effectiveEnrollmentOpts(cfg *bmc.Config, opts *BMCEnrollOptions) enrollmentFlags {
	ec := cfg.Enrollment
	if ec == nil {
		ec = bmc.DefaultEnrollmentConfig()
	}
	flags := enrollmentFlags{
		ReplaceCertificate: ec.ReplaceCertificate,
		RotatePassword:     ec.RotatePassword,
		DNSRegister:        ec.DNSRegister,
		DANEPublish:        ec.DANEPublish,
	}
	if opts == nil {
		return flags
	}
	if opts.ReplaceCertificate != nil {
		flags.ReplaceCertificate = *opts.ReplaceCertificate
	}
	if opts.RotatePassword != nil {
		flags.RotatePassword = *opts.RotatePassword
	}
	if opts.DNSRegister != nil {
		flags.DNSRegister = *opts.DNSRegister
	}
	if opts.DANEPublish != nil {
		flags.DANEPublish = *opts.DANEPublish
	}
	return flags
}

// errStoredAccountIncomplete indicates that the credential store answered
// with a record that lacks a user name or a password.
type errStoredAccountIncomplete struct{}

// Error returns the error message.
func (errStoredAccountIncomplete) Error() string {
	return "stored BMC account record is incomplete"
}

// errStoredAccountAccess indicates that the credential store could not be
// read or written. Its text is fixed because it reaches the client;
// errors.Is and errors.As find the store's error.
type errStoredAccountAccess struct {
	cause error
}

// Error returns the error message.
func (errStoredAccountAccess) Error() string {
	return "stored BMC account could not be read or written"
}

// Unwrap returns the store's error.
func (e errStoredAccountAccess) Unwrap() error { return e.cause }

// storedAccountAccessError logs the credential store's error and returns the
// step's failure, whose text does not repeat it.
func storedAccountAccessError(ctx context.Context, name string, err error) error {
	slog.ErrorContext(ctx, "bmc enroll: stored account could not be read or written",
		slog.String("name", name),
		slog.String("error", err.Error()))
	return errStoredAccountAccess{cause: err}
}

// checkStoredAccount returns the step detail for an account that is already
// stored, or an error when it lacks a user name or a password. It destroys
// creds.
func checkStoredAccount(creds *bmc.Credentials) (string, error) {
	if creds == nil || creds.Password == nil {
		return "", errStoredAccountIncomplete{}
	}
	defer creds.Destroy()
	if creds.Username == "" || creds.Password.Size() == 0 {
		return "", errStoredAccountIncomplete{}
	}
	return "already stored", nil
}

// enrollCredentials stores the profile's account under name when the
// credential store holds none, and returns the step detail. A record that is
// already stored is left as it is; one without a user name or a password is
// an error. So is a store that cannot be read (other than not-found) or
// written. A profile account that lacks a part is not stored. Neither the
// detail nor the error carries the password or the store's own text.
// Rotation is not done here.
func enrollCredentials(ctx context.Context, name string, core *enrollCore) (string, error) {
	existing, err := core.credStore.Get(ctx, name)
	if err == nil {
		// A stored account is the record of truth: never replace it with
		// the profile's, not even when it cannot be used.
		return checkStoredAccount(existing)
	}
	var notFound bmc.ErrCredentialsNotFound
	if !errors.As(err, &notFound) {
		return "", storedAccountAccessError(ctx, name, err)
	}
	var creds *bmc.Credentials
	if core.initialCreds != nil {
		creds = core.initialCreds()
	}
	if creds == nil {
		return "skipped (no password on the profile)", nil
	}
	if creds.Username == "" {
		// A record without a user name fails every later lookup.
		creds.Destroy()
		return "skipped (no user name on the profile)", nil
	}
	// Create writes only when the name has no account, so a concurrent
	// enrollment that stored first is never replaced. It takes ownership
	// of creds only when it succeeds; every other path destroys them.
	if err := core.credStore.Create(ctx, name, creds); err != nil {
		creds.Destroy()
		var exists bmc.ErrCredentialsExist
		if errors.As(err, &exists) {
			// Another writer stored an account first: it is held to the
			// same check as one that was there from the start.
			winner, err := core.credStore.Get(ctx, name)
			if err != nil {
				return "", storedAccountAccessError(ctx, name, err)
			}
			return checkStoredAccount(winner)
		}
		return "", storedAccountAccessError(ctx, name, err)
	}
	return "stored", nil
}

// updateTOFUPin persists an updated TOFU pin for a BMC endpoint into the
// platform's ParameterStore-backed pin store. It mirrors the pattern in
// buildTOFUResolverOpts: get the *quicbaas.Factory, obtain its SDKClient, and
// call NewTOFUPinStore. Failures are treated as non-fatal by the ceremony step.
func (app *App) updateTOFUPin(ctx context.Context, host string, port int, spkiPin, certFP string) error {
	dbFactory, ok := app.daoFactory.(*quicbaas.Factory)
	if !ok || dbFactory == nil {
		return nil
	}
	sdkClient := dbFactory.SDKClient()
	if sdkClient == nil {
		return nil
	}
	pinStore, err := quicbaas.NewTOFUPinStore(sdkClient)
	if err != nil {
		return err
	}
	return pinStore.Put(ctx, &trust.TOFUPin{
		Host:            host,
		Port:            port,
		SPKISHA256:      spkiPin,
		CertFingerprint: certFP,
		FirstSeen:       time.Now().UTC(),
		Source:          "enrollment",
	})
}

// loadDeviceForEnroll loads a Device entity for the enrollment ceremony.
func (app *App) loadDeviceForEnroll(ctx context.Context, id uint64) (*entities.Device, error) {
	sr, err := app.ServiceRegistry()
	if err != nil {
		return nil, ErrBMCEnrollDeviceLoad{DeviceID: id, Cause: err}
	}
	svc := sr.DeviceService()
	if svc == nil {
		return nil, ErrBMCEnrollDeviceLoad{DeviceID: id, Cause: &MessageError{Msg: "device service not available"}}
	}
	return svc.Get(ctx, id)
}

// saveDeviceForEnroll saves a Device entity after the enrollment ceremony.
func (app *App) saveDeviceForEnroll(ctx context.Context, d *entities.Device) error {
	sr, err := app.ServiceRegistry()
	if err != nil {
		return ErrBMCEnrollDeviceSave{DeviceID: d.ID, Cause: err}
	}
	svc := sr.DeviceService()
	if svc == nil {
		return ErrBMCEnrollDeviceSave{DeviceID: d.ID, Cause: &MessageError{Msg: "device service not available"}}
	}
	return svc.Save(ctx, d)
}

// certSPKISHA256 returns the hex-encoded SHA-256 of a certificate's
// SubjectPublicKeyInfo DER block.
func certSPKISHA256(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// certDERSHA256 returns the hex-encoded SHA-256 of the full certificate DER.
func certDERSHA256(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// parsePEMCert parses the first CERTIFICATE block from PEM data.
func parsePEMCert(pemData []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(pemData)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, &MessageError{Msg: "no CERTIFICATE PEM block found"}
	}
	return x509.ParseCertificate(block.Bytes)
}
