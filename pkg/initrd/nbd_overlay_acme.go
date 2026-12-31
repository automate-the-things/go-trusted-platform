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
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
)

const (
	// DefaultIdentityEnrollTimeout bounds one enrollment, the control plane's
	// call back to the node included.
	DefaultIdentityEnrollTimeout = 5 * time.Minute

	// enrollChallengePort is the port the control plane's enroll-01 verifier
	// calls.
	enrollChallengePort = 8080

	enrollChallenge    = "enroll-01"
	acmeDirectoryPath  = "/acme/directory"
	acmeRequestTimeout = time.Minute
	// initrdACMEContact is sent because the server refuses an account with
	// no contact.
	initrdACMEContact = "enroll-01@initrd.invalid"
)

// ACMEIdentityClient is the IdentityClient of a node that has no disk yet.
// It needs the node's TPM, the control plane's address and the CA bundle, and
// nothing of it is written to a file: the ACME account lives in memory for one
// enrollment, and the certificates go where the TPM's configuration puts them
// (its NVRAM when CertHandle is set).
//
// The TPM must hold its EK certificate: the control plane issues an IDevID
// only against one.
type ACMEIdentityClient struct {
	TPM xkmssdk.TrustedPlatformModule
	// ControlPlane is the ACME server, https://host[:port].
	ControlPlane string
	// CABundle is the PEM bundle that verifies ControlPlane; required, there
	// is no other source of trust and no insecure mode.
	CABundle []byte
	// Address is the node's own address on the provisioning network. The
	// challenge is answered on it, and the control plane calls it.
	Address netip.Addr
	// CommonName names the node in its order.
	CommonName string
	// Port is the port the challenge is answered on; 8080, which the control
	// plane calls, when zero.
	Port int
	// Timeout bounds the enrollment; DefaultIdentityEnrollTimeout when zero.
	Timeout time.Duration
	// Logger is optional.
	Logger *slog.Logger
}

// EnrollIdentity returns the IDevID certificate the TPM holds while it is
// valid, and makes no request then. Otherwise it orders one with enroll-01 and
// gives it, with the IAK certificate issued beside it, to the TPM. An error is
// an *IdentityEnrollError naming the step that failed.
func (c *ACMEIdentityClient) EnrollIdentity(ctx context.Context) (*x509.Certificate, error) {
	logger := c.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	if c.TPM == nil {
		return nil, &IdentityEnrollError{Step: IdentityEnrollStepSettings, Err: &MessageError{Msg: "no TPM is configured"}}
	}
	held, err := c.heldIDevID(time.Now())
	if err == nil {
		return held, nil
	}
	logger.Info("the TPM holds no IDevID certificate to present, ordering one", slog.String("reason", err.Error()))

	directory, err := c.directoryURL()
	if err != nil {
		return nil, &IdentityEnrollError{Step: IdentityEnrollStepSettings, Err: err}
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = DefaultIdentityEnrollTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	idevid, iak, err := c.order(ctx, directory, logger)
	if err != nil {
		return nil, &IdentityEnrollError{Step: IdentityEnrollStepOrder, Err: err}
	}
	// The IDevID certificate is stored last, so a TPM that holds one holds
	// the IAK certificate too.
	if err := storeCertificate(iak, c.TPM.ProvisionIAKCert, c.TPM.DeleteIAKCertificate); err != nil {
		return nil, &IdentityEnrollError{Step: IdentityEnrollStepStoreIAK, Err: err}
	}
	if err := storeCertificate(idevid, c.TPM.ProvisionIDevIDCert, c.TPM.DeleteIDevIDCertificate); err != nil {
		return nil, &IdentityEnrollError{Step: IdentityEnrollStepStoreIDevID, Err: err}
	}
	return idevid, nil
}

// heldIDevID is the IDevID certificate the TPM holds, or why the node cannot
// present it at now. One that cannot be read counts as not held: a start
// interrupted while it was written must not stop the next one.
func (c *ACMEIdentityClient) heldIDevID(now time.Time) (*x509.Certificate, error) {
	cert, err := c.TPM.IDevIDCertificate()
	if err != nil {
		return nil, err
	}
	key, err := c.TPM.IDevID()
	if err != nil {
		return nil, err
	}
	pub, ok := key.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(cert.PublicKey) {
		return nil, &MessageError{Msg: "the IDevID certificate is not for the TPM's IDevID key"}
	}
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return nil, &MessageError{Msg: fmt.Sprintf("the IDevID certificate is valid from %s to %s",
			cert.NotBefore.Format(time.RFC3339), cert.NotAfter.Format(time.RFC3339))}
	}
	return cert, nil
}

// directoryURL checks every setting an order needs, so nothing is sent unless
// the server can be verified, and returns the ACME directory's address.
func (c *ACMEIdentityClient) directoryURL() (string, error) {
	u, err := url.Parse(c.ControlPlane)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", &MessageError{Msg: fmt.Sprintf("control plane %q is not an https URL", c.ControlPlane)}
	}
	if !x509.NewCertPool().AppendCertsFromPEM(c.CABundle) {
		return "", &MessageError{Msg: "the CA bundle holds no certificate"}
	}
	if !c.Address.IsValid() || c.Address.IsUnspecified() {
		return "", &MessageError{Msg: "no node address is configured"}
	}
	return strings.TrimRight(c.ControlPlane, "/") + acmeDirectoryPath, nil
}

// order runs enroll-01 through the SDK's client, with an account key made for
// this order.
func (c *ACMEIdentityClient) order(ctx context.Context, directory string, logger *slog.Logger) (idevid, iak *x509.Certificate, err error) {
	account, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	client, err := trustedca.NewACMEClient(&trustedca.ACMEClientParams{
		AccountEmail:  initrdACMEContact,
		AccountSigner: account,
		Config: &trustedca.ACMEClientConfig{
			DirectoryURL: directory,
			// The bundle is all that is trusted: neither the system's roots
			// nor a bundle the server offers.
			SystemCertPool:      false,
			RequestServerBundle: false,
			TrustedRoots:        []string{string(c.CABundle)},
			Timeout:             acmeRequestTimeout,
		},
		Logger:  logger,
		Storage: unsavedACMEAccounts{},
	})
	if err != nil {
		return nil, nil, err
	}
	port := c.Port
	if port == 0 {
		port = enrollChallengePort
	}
	result, err := client.EnrollDevice(ctx, &trustedca.ACMEEnrollmentConfig{
		Challenge:  enrollChallenge,
		IPAddress:  c.Address.String(),
		ListenHost: c.Address.String(),
		Port:       strconv.Itoa(port),
		CommonName: c.CommonName,
		// enroll-01 creates no key: the IDevID and the IAK are the TPM's
		// own, so the adapter needs no store for key blobs.
		TPMModule: enrollingTPM{trustedca.NewACMEXKMSTPMAdapter(c.TPM, nil)},
	})
	if err != nil {
		return nil, nil, err
	}
	if result.IDevIDCertificate == nil || result.IAKCertificate == nil {
		return nil, nil, &MessageError{Msg: "the control plane issued no IDevID or no IAK certificate"}
	}
	return result.IDevIDCertificate, result.IAKCertificate, nil
}

// enrollingTPM is the SDK's TPM adapter without its store of the IAK
// certificate. EnrollIdentity stores both certificates once the order is
// complete, and replaces what an NVRAM index already holds; the SDK's client
// would write the index as it is and fail on a node that renews its identity.
type enrollingTPM struct {
	*trustedca.ACMEXKMSTPMAdapter
}

// ProvisionIAKCert stores nothing.
func (enrollingTPM) ProvisionIAKCert(*x509.Certificate) error { return nil }

// storeCertificate gives cert to the TPM. An NVRAM index is written once, so
// one that already holds a certificate is removed and written again.
func storeCertificate(cert *x509.Certificate, provision func(*x509.Certificate) error, remove func() error) error {
	err := provision(cert)
	if err == nil {
		return nil
	}
	if remove() != nil {
		return err
	}
	return provision(cert)
}

// unsavedACMEAccounts is the account store the SDK's client requires. The
// client only saves to it, and the account ends with its enrollment.
type unsavedACMEAccounts struct {
	trustedca.GenericDAO[*trustedca.ACMEAccountEntity]
}

// Save keeps nothing.
func (unsavedACMEAccounts) Save(context.Context, *trustedca.ACMEAccountEntity) error { return nil }
