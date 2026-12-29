package initrd

import (
	"context"
	"crypto/x509"
	"fmt"
)

// IdentityClient is the existing enroll-01 client: the ACME client in
// go-quicbaas/sdk/go/xkms/acme as App.EnrollIdentity
// (pkg/app/enroll_identity.go) and the installer seam
// installer.IdentityEnroller call it. The initrd takes the same client;
// there is no second enrollment path. ACMEIdentityClient calls it on a node
// that has no datastore and no platform CA.
type IdentityClient interface {
	EnrollIdentity(ctx context.Context) (*x509.Certificate, error)
}

var _ IdentityClient = (*ACMEIdentityClient)(nil)

// ACMEIdentityEnroll is the diskless-nbd attach's enroll-01 step
// (NBDIdentityEnroller). It runs on the provisioning network, before the
// device configuration is fetched, and refuses unless the client returns
// an IDevID.
type ACMEIdentityEnroll struct {
	Client IdentityClient
	// IDevID is the certificate enroll-01 issued, set on success.
	IDevID *x509.Certificate
}

// Enroll enrolls the node through Client.
func (e *ACMEIdentityEnroll) Enroll(ctx context.Context) error {
	e.IDevID = nil
	if e.Client == nil {
		return &MessageError{Msg: "enroll-01: no enrollment client is configured"}
	}
	cert, err := e.Client.EnrollIdentity(ctx)
	if err != nil {
		return fmt.Errorf("enroll-01: %w", err)
	}
	if cert == nil {
		return &MessageError{Msg: "enroll-01: enrollment returned no IDevID certificate"}
	}
	e.IDevID = cert
	return nil
}
