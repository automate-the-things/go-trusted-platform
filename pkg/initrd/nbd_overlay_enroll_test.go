package initrd

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
)

// Compile-time proof that the enroll-01 adapter is the attach's second step.
var _ NBDIdentityEnroller = (*ACMEIdentityEnroll)(nil)

type fakeIdentityClient struct {
	cert  *x509.Certificate
	err   error
	calls int
}

func (f *fakeIdentityClient) EnrollIdentity(context.Context) (*x509.Certificate, error) {
	f.calls++
	return f.cert, f.err
}

// TestACMEIdentityEnroll_UsesExistingClient proves the step enrolls through
// the one enroll-01 client it is given and keeps the IDevID it returns.
func TestACMEIdentityEnroll_UsesExistingClient(t *testing.T) {
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: "node-7"}, SerialNumber: big.NewInt(7)}
	c := &fakeIdentityClient{cert: cert}
	step := &ACMEIdentityEnroll{Client: c}
	if err := step.Enroll(context.Background()); err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if c.calls != 1 {
		t.Errorf("client called %d times, want 1", c.calls)
	}
	if step.IDevID != cert {
		t.Errorf("IDevID = %v, want the client's certificate", step.IDevID)
	}
}

// TestACMEIdentityEnroll_Refuses proves the step fails, so the attach stops
// before the device configuration, when there is no client, the client
// fails, or it returns no IDevID.
func TestACMEIdentityEnroll_Refuses(t *testing.T) {
	boom := errors.New("enroll-01 challenge failed")
	cases := map[string]*ACMEIdentityEnroll{
		"no client":   {},
		"client fail": {Client: &fakeIdentityClient{err: boom}},
		"no IDevID":   {Client: &fakeIdentityClient{}},
	}
	for name, step := range cases {
		t.Run(name, func(t *testing.T) {
			err := step.Enroll(context.Background())
			if err == nil {
				t.Fatal("Enroll succeeded")
			}
			if name == "client fail" && !errors.Is(err, boom) {
				t.Errorf("error %v does not wrap the client's", err)
			}
			if step.IDevID != nil {
				t.Errorf("IDevID kept after a refusal")
			}
		})
	}
}
