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
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"time"

	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
	"github.com/jeremyhahn/go-trusted-platform/internal/certpath"
	"github.com/jeremyhahn/go-trusted-platform/pkg/installer"
	"github.com/jeremyhahn/go-trusted-platform/pkg/provisioning"
	localcertstore "github.com/jeremyhahn/go-trusted-platform/pkg/store/certstore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util"
)

// The installer enrols a diskless-nbd node through the App's enrollment
// client: there is no second one.
var _ installer.IdentityEnroller = (*App)(nil)

// enrollmentTimeout bounds one ACME device enrollment.
const enrollmentTimeout = 5 * time.Minute

const (
	// preferredIPMacro asks for the host's preferred IPv4 address.
	preferredIPMacro = "${PREFERRED_IP}"
	// enrollmentIPSetting is the setting enrollmentAddress reads.
	enrollmentIPSetting = "acme.client.enrollment.ip"
)

// enrolledIdentity is what ACME device enrollment issued: the IAK and IDevID
// certificates and the chain of the CA that issued them.
type enrolledIdentity struct {
	iak    *x509.Certificate
	idevid *x509.Certificate
	chain  []*x509.Certificate
}

// deviceEnrollFunc runs one ACME device enrollment. It is the go-quicbaas
// SDK client's EnrollDevice unless a test replaces it.
type deviceEnrollFunc func(ctx context.Context, config *trustedca.ACMEEnrollmentConfig) (*enrolledIdentity, error)

// acmeEnrollDevice enrols through the App's SDK ACME client.
func (app *App) acmeEnrollDevice(ctx context.Context, config *trustedca.ACMEEnrollmentConfig) (*enrolledIdentity, error) {
	result, err := app.ACMEClient.EnrollDevice(ctx, config)
	if err != nil {
		return nil, err
	}
	return &enrolledIdentity{
		iak:    result.IAKCertificate,
		idevid: result.IDevIDCertificate,
		chain:  result.Chain,
	}, nil
}

// enrollmentReady reports what EnrollIdentity needs and the App lacks.
func (app *App) enrollmentReady() error {
	if app.ACMEConfig == nil || app.ACMEConfig.Client == nil || app.ACMEConfig.Client.Enrollment == nil {
		return ErrEnrollmentUnavailable{Missing: "the acme.client.enrollment configuration"}
	}
	if app.TPM == nil {
		return ErrEnrollmentUnavailable{Missing: "an open TPM"}
	}
	if app.CA == nil {
		return ErrEnrollmentUnavailable{Missing: "the platform CA"}
	}
	return nil
}

// ekCertRequestFunc requests an EK certificate by endorse-01. It is the
// go-quicbaas SDK client's RequestEndorsementKeyCertificate unless a test
// replaces it.
type ekCertRequestFunc func(ctx context.Context, config *trustedca.ACMEEnrollmentConfig) (*x509.Certificate, error)

// enrollmentAddress returns the address an enrollment request carries: the
// configured one, with ${PREFERRED_IP} replaced by the host's preferred IPv4
// address, because the ACME client takes plain addresses only. A host that has
// none gets ErrNoPreferredIPv4. The caller has checked that the enrollment
// configuration is present.
func (app *App) enrollmentAddress() (string, error) {
	address := app.ACMEConfig.Client.Enrollment.IPAddress
	if address != preferredIPMacro {
		return address, nil
	}
	preferred := app.preferredIPv4
	if preferred == nil {
		preferred = util.PreferredIPv4
	}
	ip := preferred()
	if ip == nil {
		return "", ErrNoPreferredIPv4{Setting: enrollmentIPSetting}
	}
	address = ip.String()
	app.Logger.Info("Resolved PREFERRED_IP for ACME enrollment", "ip", address)
	return address, nil
}

// EnrollIdentity enrols the device with the OEM Enterprise / Privacy CA over
// ACME (enroll-01 or endorse-01, as acme.client.enrollment.challenge selects)
// through the go-quicbaas SDK client, stores the issued IAK and IDevID
// certificates, and returns the IDevID certificate (nil when the server
// issued none). It is the enrollment step of CompletePlatformIdentity and the
// installer's IdentityEnroller for a diskless-nbd install.
func (app *App) EnrollIdentity(ctx context.Context) (*x509.Certificate, error) {
	if err := app.enrollmentReady(); err != nil {
		return nil, err
	}
	// Resolved before the ACME client is built: building it registers an
	// account with the server.
	enrollmentIP, err := app.enrollmentAddress()
	if err != nil {
		return nil, err
	}
	enroll := app.enrollDevice
	if enroll == nil {
		if app.ACMEClient == nil {
			if err := app.InitACMEClient(ctx, true); err != nil {
				return nil, err
			}
		}
		enroll = app.acmeEnrollDevice
	}

	enrollCtx, cancelEnroll := context.WithTimeout(ctx, enrollmentTimeout)
	defer cancelEnroll()

	enrollConfig := &trustedca.ACMEEnrollmentConfig{
		Challenge:  app.ACMEConfig.Client.Enrollment.Challenge,
		IPAddress:  enrollmentIP,
		TPMModule:  trustedca.NewACMEXKMSTPMAdapter(app.TPM, app.tpmKeyBackend()),
		CommonName: app.enrollmentName(),
	}
	enrolled, err := enroll(enrollCtx, enrollConfig)
	if err != nil {
		return nil, err
	}

	// Checked and staged before the IDevID is stored: an enrollment whose
	// chain holds a certificate that is not in the IDevID's own chain is
	// refused. The SDK's client has stored the IAK certificate by then; the
	// identity is complete only with the IDevID certificate beside it.
	keptChain := &StagedIDevIDChain{}
	if enrolled.idevid != nil {
		keptChain, err = StageIDevIDChain(app.PlatformDir, enrolled.idevid, enrolled.chain)
		if err != nil {
			return nil, err
		}
		defer keptChain.Discard()
	}

	// Persist the CA that issued this device's identity, BEFORE the
	// leaves below, so their issuer is resolvable the moment they
	// land.
	//
	// The IAK and IDevID are issued by the ENROLLMENT SERVER's CA --
	// the control plane, acting as the enterprise/privacy CA -- not
	// by anything this node holds. CA.RootCertificate walks only the
	// local certificate store plus this CA's own cached root and
	// intermediate, so without the issuing chain in that store it
	// returns ErrRootNotFound for the node's own certificate. Three
	// callers depend on resolving it and all failed identically:
	// caller admission for attestation (every enrolled node compiled
	// a policy admitting nobody), the post-enrollment provisioning
	// TLS pool, and heartbeat.
	//
	// The chain arrives because enroll-01 now returns it after the
	// end-entity certificates, per RFC 8555 section 7.4.2
	// (go-xkms#556, released in v0.12.0-alpha). An older enrollment
	// server sends none, leaving Chain empty -- which is why this is
	// tolerant rather than fatal: the node still enrolls, and the
	// anchor gap surfaces where it is diagnosable.
	for _, issuer := range enrolled.chain {
		app.Logger.Info("Importing issuing chain certificate from ACME enrollment",
			slog.String("subject", issuer.Subject.CommonName),
			slog.String("issuer", issuer.Issuer.CommonName))
		if err := app.CA.ImportCertificate(ctx, issuer); err != nil {
			app.Logger.Error(err, slog.String("context", "Failed to import issuing chain certificate"),
				slog.String("subject", issuer.Subject.CommonName))
		}
	}
	if len(enrolled.chain) == 0 {
		app.Logger.Warn("ACME enrollment returned no issuing chain; this node cannot resolve the CA that issued its own IDevID",
			slog.String("remedy", "the enrollment server predates go-xkms v0.12.0-alpha (go-xkms#556)"))
	}

	// Import the IAK certificate from ACME enrollment
	if enrolled.iak != nil {
		app.Logger.Info("Importing IAK certificate from ACME enrollment",
			slog.String("subject", enrolled.iak.Subject.CommonName))
		if err := app.CA.ImportCertificate(ctx, enrolled.iak); err != nil {
			app.Logger.Error(err, slog.String("context", "Failed to import IAK certificate"))
		}
		// Persist to the TPM certificate store: the daemon's IDevID
		// API surface reads it from there, and its presence is what
		// marks the platform identity complete on later boots.
		if err := app.TPM.ProvisionIAKCert(enrolled.iak); err != nil {
			return nil, &WrappedError{Msg: "failed to store IAK certificate in the TPM certificate store", Err: err}
		}
		fmt.Println("IAK Certificate:")
		fmt.Println(localcertstore.ToString(enrolled.iak))
	}

	// Import the IDevID certificate from ACME enrollment
	if enrolled.idevid != nil {
		app.Logger.Info("Importing IDevID certificate from ACME enrollment",
			slog.String("subject", enrolled.idevid.Subject.CommonName))
		if err := app.CA.ImportCertificate(ctx, enrolled.idevid); err != nil {
			app.Logger.Error(err, slog.String("context", "Failed to import IDevID certificate"))
		}
		if err := app.TPM.ProvisionIDevIDCert(enrolled.idevid); err != nil {
			return nil, &WrappedError{Msg: "failed to store IDevID certificate in the TPM certificate store", Err: err}
		}
		if err := keptChain.Commit(); err != nil {
			return nil, err
		}
		fmt.Println("IDevID Certificate:")
		fmt.Println(localcertstore.ToString(enrolled.idevid))

		// Perform post-enrollment provisioning: fetch profile and activate
		// This uses mTLS with the IDevID certificate to authenticate
		profile, activateResp, provErr := app.FetchProfileAndActivate(ctx, enrolled.idevid)
		if provErr != nil {
			app.Logger.Warn("Post-enrollment provisioning failed (non-fatal)",
				slog.String("error", provErr.Error()))
		} else if profile != nil && activateResp != nil {
			app.Logger.Info("Post-enrollment provisioning completed",
				slog.String("serial", profile.SerialNumber),
				slog.Int("admitted_vlan", int(profile.AdmittedNetwork.VLAN)),
				slog.String("activation_status", activateResp.Status))
		}
	}
	return enrolled.idevid, nil
}

// storeLocalIdentity stores the IAK and IDevID certificates that platformCA
// issued, in the CA and in the TPM certificate store, and keeps the CA
// certificates above the IDevID certificate. The kept chain is replaced only
// once both certificates are stored.
func (app *App) storeLocalIdentity(
	ctx context.Context,
	platformCA quicbaasca.CACertificateAuthority,
	iakDER, idevidDER []byte) error {

	iakCert, err := x509.ParseCertificate(iakDER)
	if err != nil {
		return err
	}
	idevidCert, err := x509.ParseCertificate(idevidDER)
	if err != nil {
		return err
	}

	// Stage the CA certificates above the IDevID certificate
	// before anything is stored, as on enrollment.
	caBundle, err := platformCA.CABundle()
	if err != nil {
		return &WrappedError{Msg: "failed to read the CA bundle that issued the IDevID certificate", Err: err}
	}
	caCerts, err := provisioning.ParseCertificateChain(caBundle)
	if err != nil {
		return &WrappedError{Msg: "failed to parse the CA bundle that issued the IDevID certificate", Err: err}
	}
	keptChain, err := app.stageIDevIDChainFrom(idevidCert, caCerts)
	if err != nil {
		return err
	}
	defer keptChain.Discard()

	// Import the IAK certificate
	if err := platformCA.ImportCertificate(ctx, iakCert); err != nil {
		return err
	}
	// Persist to the TPM certificate store: the daemon's IDevID
	// API surface reads it from there, and its presence is what
	// marks the platform identity complete on later boots.
	if err := app.TPM.ProvisionIAKCert(iakCert); err != nil {
		return &WrappedError{Msg: "failed to store IAK certificate in the TPM certificate store", Err: err}
	}

	// Import the IDevID certificate
	if err := platformCA.ImportCertificate(ctx, idevidCert); err != nil {
		return err
	}
	if err := app.TPM.ProvisionIDevIDCert(idevidCert); err != nil {
		return &WrappedError{Msg: "failed to store IDevID certificate in the TPM certificate store", Err: err}
	}
	return keptChain.Commit()
}

const (
	// idevidChainDir is the directory under the platform directory that holds
	// the kept issuers of the device's IDevID certificate.
	idevidChainDir = "identity"
	// idevidChainFile is the record in idevidChainDir.
	idevidChainFile = "idevid-chain.pem"
)

// ErrForeignChainCertificate refuses a certificate that was supplied with the
// device's IDevID certificate and is not on the path from it to its root.
type ErrForeignChainCertificate struct {
	// Subject is the subject of the refused certificate.
	Subject string
	// Serial is the serial number of the refused certificate, in hex.
	Serial string
	// Device is the subject of the device certificate.
	Device string
}

// Error implements the error interface.
func (e ErrForeignChainCertificate) Error() string {
	return fmt.Sprintf("app: certificate %q (serial %s) is not in the chain of the device certificate %q",
		e.Subject, e.Serial, e.Device)
}

// ErrIDevIDChainDirMissing refuses to keep the issuers of an IDevID
// certificate when no platform directory is known to keep them in.
type ErrIDevIDChainDirMissing struct{}

// Error implements the error interface.
func (ErrIDevIDChainDirMissing) Error() string {
	return "app: the issuers of the IDevID certificate cannot be kept: no platform directory is configured"
}

// IDevIDChainPath is the file under platformDir that keeps the issuers of the
// device's IDevID certificate.
func IDevIDChainPath(platformDir string) string {
	return filepath.Join(platformDir, idevidChainDir, idevidChainFile)
}

// orderIDevIDIssuers returns the supplied certificates as the path from the
// device certificate towards its root: its issuer first, each certificate
// signed by the next. Repeats, and copies of the device certificate, are
// dropped. A certificate that is not on that path is refused with
// ErrForeignChainCertificate. The path may end before the root, and a root on
// it is kept like any other certificate: being kept is no statement of trust,
// and neither is it a check of validity periods.
func orderIDevIDIssuers(device *x509.Certificate, supplied []*x509.Certificate) ([]*x509.Certificate, error) {
	path, rest := idevidIssuerPath(device, supplied)
	if len(rest) > 0 {
		return nil, ErrForeignChainCertificate{
			Subject: rest[0].Subject.String(),
			Serial:  rest[0].SerialNumber.Text(16),
			Device:  device.Subject.String(),
		}
	}
	return path, nil
}

// idevidIssuerPath splits the supplied certificates into the ordered path
// above the device certificate and the ones that are not on it. The path ends
// at a self-signed certificate or where the next issuer is missing. Every step
// takes one certificate out of the supplied ones, so it ends for any input,
// also for certificates that signed each other.
func idevidIssuerPath(device *x509.Certificate, supplied []*x509.Certificate) (path, rest []*x509.Certificate) {
	rest = make([]*x509.Certificate, 0, len(supplied))
	for _, cert := range supplied {
		if !cert.Equal(device) && !slices.ContainsFunc(rest, cert.Equal) {
			rest = append(rest, cert)
		}
	}
	for current := device; !certpath.SelfSigned(current); {
		next := slices.IndexFunc(rest, func(candidate *x509.Certificate) bool {
			return bytes.Equal(candidate.RawSubject, current.RawIssuer) &&
				current.CheckSignatureFrom(candidate) == nil
		})
		if next < 0 {
			break
		}
		current = rest[next]
		path = append(path, current)
		rest = slices.Delete(rest, next, next+1)
	}
	return path, rest
}

// StagedIDevIDChain is a checked set of issuers, written next to the kept
// record and not yet in its place. Commit puts it there once the device
// certificate is stored; Discard drops it.
type StagedIDevIDChain struct {
	path string // the record; empty without a platform directory
	temp string // the staged file; empty when there is nothing to keep
}

// StageIDevIDChain checks that every supplied certificate is on the path from
// the device certificate to its root and writes them to a temporary file, so
// that a refusal or a full disk is known before the device certificate is
// stored. The record is the device certificate followed by its issuers in
// order: a reader tells from the first certificate whether the record belongs
// to the installed one.
func StageIDevIDChain(platformDir string, device *x509.Certificate, supplied []*x509.Certificate) (*StagedIDevIDChain, error) {
	issuers, err := orderIDevIDIssuers(device, supplied)
	if err != nil {
		return nil, err
	}
	if platformDir == "" {
		if len(issuers) > 0 {
			return nil, ErrIDevIDChainDirMissing{}
		}
		return &StagedIDevIDChain{}, nil
	}
	staged := &StagedIDevIDChain{path: IDevIDChainPath(platformDir)}
	if len(issuers) == 0 {
		return staged, nil
	}
	var record bytes.Buffer
	for _, cert := range append([]*x509.Certificate{device}, issuers...) {
		if err := pem.Encode(&record, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}); err != nil {
			return nil, &WrappedError{Msg: "failed to encode the IDevID certificate chain", Err: err}
		}
	}
	if err := staged.write(record.Bytes()); err != nil {
		staged.Discard()
		return nil, &WrappedError{Msg: "failed to write the IDevID certificate chain", Err: err}
	}
	return staged, nil
}

// stageIDevIDChainFrom stages the issuers of the device certificate found among
// known, the CA certificates at hand where the identity comes from. Unlike the
// ones a caller supplies with a certificate, those may hold certificates of
// other chains, which are not kept.
func (app *App) stageIDevIDChainFrom(device *x509.Certificate, known []*x509.Certificate) (*StagedIDevIDChain, error) {
	path, _ := idevidIssuerPath(device, known)
	return StageIDevIDChain(app.PlatformDir, device, path)
}

// write stores the record, synced, in a temporary file in its directory.
func (c *StagedIDevIDChain) write(record []byte) error {
	dir := filepath.Dir(c.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, "."+idevidChainFile+"-*.tmp")
	if err != nil {
		return err
	}
	c.temp = file.Name()
	_, err = file.Write(record)
	if err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}

// Commit renames the staged file over the kept record. With nothing staged it
// removes the record of the certificate that was installed before.
func (c *StagedIDevIDChain) Commit() error {
	if c.path == "" {
		return nil
	}
	if c.temp == "" {
		return removeIDevIDChainRecord(c.path)
	}
	if err := os.Rename(c.temp, c.path); err != nil {
		return &WrappedError{Msg: "failed to keep the IDevID certificate chain", Err: err}
	}
	c.temp = ""
	return syncIDevIDChainDir(c.path)
}

// Discard removes the staged file. After Commit it does nothing.
func (c *StagedIDevIDChain) Discard() {
	if c.temp != "" {
		_ = os.Remove(c.temp)
		c.temp = ""
	}
}

// RemoveIDevIDChain removes the kept issuers of the IDevID certificate. No
// record, or no platform directory, is no error.
func RemoveIDevIDChain(platformDir string) error {
	if platformDir == "" {
		return nil
	}
	return removeIDevIDChainRecord(IDevIDChainPath(platformDir))
}

func removeIDevIDChainRecord(path string) error {
	err := os.Remove(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return &WrappedError{Msg: "failed to remove the kept IDevID certificate chain", Err: err}
	}
	return syncIDevIDChainDir(path)
}

// syncIDevIDChainDir makes a rename or a removal in the record's directory
// survive a power loss.
func syncIDevIDChainDir(path string) error {
	dir, err := os.Open(filepath.Dir(path))
	if err == nil {
		err = errors.Join(dir.Sync(), dir.Close())
	}
	if err != nil {
		return &WrappedError{Msg: "failed to sync the directory of the IDevID certificate chain", Err: err}
	}
	return nil
}
