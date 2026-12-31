package barrier

import (
	"context"
	"errors"
	"testing"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
)

// covCeremony is a recording fake of the SDK ceremony client.
type covCeremony struct {
	quicbaassdk.QRDBCeremonyClient
	err error

	initReq          *quicbaassdk.QRDBCeremonyInitializeRequest
	certBeginReq     *quicbaassdk.QRDBClaimCertBeginRequest
	certCompleteReq  *quicbaassdk.QRDBClaimCertCompleteRequest
	shareBeginReq    *quicbaassdk.QRDBBeginClaimShareRequest
	shareCompleteReq *quicbaassdk.QRDBCompleteClaimShareRequest
}

func (f *covCeremony) CeremonyInitialize(_ context.Context, req *quicbaassdk.QRDBCeremonyInitializeRequest) (*quicbaassdk.QRDBCeremonyInitializeResponse, error) {
	f.initReq = req
	if f.err != nil {
		return nil, f.err
	}
	return &quicbaassdk.QRDBCeremonyInitializeResponse{
		SPKIPin:    "spki-pin",
		CACertPEM:  "ca-pem",
		TLSCertPEM: "tls-pem",
		State:      "awaiting_claims",
		ShareCount: len(req.Officers),
	}, nil
}

func (f *covCeremony) CeremonyStatus(context.Context) (*quicbaassdk.QRDBCeremonyStatusResponse, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &quicbaassdk.QRDBCeremonyStatusResponse{State: "complete", SPKIPin: "spki-pin"}, nil
}

func (f *covCeremony) CeremonyClaimCertBegin(_ context.Context, req *quicbaassdk.QRDBClaimCertBeginRequest) (*quicbaassdk.QRDBClaimCertBeginResponse, error) {
	f.certBeginReq = req
	if f.err != nil {
		return nil, f.err
	}
	return &quicbaassdk.QRDBClaimCertBeginResponse{NonceHex: "c0ffee", ExpiresAt: "2026-10-30T00:05:00Z"}, nil
}

func (f *covCeremony) CeremonyClaimCertComplete(_ context.Context, req *quicbaassdk.QRDBClaimCertCompleteRequest) (*quicbaassdk.QRDBClaimCertCompleteResponse, error) {
	f.certCompleteReq = req
	if f.err != nil {
		return nil, f.err
	}
	return &quicbaassdk.QRDBClaimCertCompleteResponse{CertPEM: "officer-pem", CACertPEM: "ca-pem"}, nil
}

func (f *covCeremony) CeremonyBeginClaimShare(_ context.Context, req *quicbaassdk.QRDBBeginClaimShareRequest) (*quicbaassdk.QRDBBeginClaimShareResponse, error) {
	f.shareBeginReq = req
	if f.err != nil {
		return nil, f.err
	}
	return &quicbaassdk.QRDBBeginClaimShareResponse{NonceHex: "beef", ExpiresAt: "2026-10-30T00:10:00Z"}, nil
}

func (f *covCeremony) CeremonyCompleteClaimShare(_ context.Context, req *quicbaassdk.QRDBCompleteClaimShareRequest) (*quicbaassdk.QRDBCompleteClaimShareResponse, error) {
	f.shareCompleteReq = req
	if f.err != nil {
		return nil, f.err
	}
	return &quicbaassdk.QRDBCompleteClaimShareResponse{ShareJSON: `{"index":1}`}, nil
}

func ceremonyConfig() *Config {
	return &Config{SealStrategy: SealStrategyShamir, ShamirThreshold: 2, ShamirShares: 3}
}

func TestManager_CeremonyInitialize_MapsOfficers(t *testing.T) {
	m, sec := covManager(t, ceremonyConfig())
	cfg := &CeremonyConfig{
		SOPin:     "so-pin",
		UserPin:   "user-pin",
		Threshold: 2,
		Officers: []OfficerConfig{
			{Username: "alice", CSRPEM: []byte("alice-csr")},
			{Username: "bob", CSRPEM: []byte("bob-csr")},
		},
	}
	res, err := m.CeremonyInitialize(context.Background(), cfg)
	if err != nil {
		t.Fatalf("CeremonyInitialize: %v", err)
	}
	want := CeremonyInitResult{SPKIPin: "spki-pin", CACertPEM: "ca-pem", TLSCertPEM: "tls-pem", State: "awaiting_claims", ShareCount: 2}
	if *res != want {
		t.Errorf("result %+v, want %+v", *res, want)
	}
	req := sec.ceremony.initReq
	if req.SOPin != "so-pin" || req.UserPin != "user-pin" || req.Threshold != 2 || len(req.Officers) != 2 {
		t.Fatalf("SDK request %+v", req)
	}
	if req.Officers[1].Username != "bob" || req.Officers[1].CSRPEM != "bob-csr" {
		t.Errorf("officer mapped as %+v", req.Officers[1])
	}
}

func TestManager_CeremonyInitialize_Rejections(t *testing.T) {
	cfg := &CeremonyConfig{Threshold: 2}
	tests := []struct {
		name   string
		config *Config
		ctx    context.Context
		cfg    *CeremonyConfig
		want   error
	}{
		{"nil context", ceremonyConfig(), nil, cfg, ErrNilContext},
		{"nil ceremony config", ceremonyConfig(), context.Background(), nil, ErrNilConfig},
		{"strategy without ceremony", &Config{SealStrategy: SealStrategyTPM2}, context.Background(), cfg, ErrCeremonyNotSupported},
		{"single-key passphrase", &Config{SealStrategy: SealStrategyPassphrase}, context.Background(), cfg, ErrCeremonyNotSupported},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, sec := covManager(t, tt.config)
			if _, err := m.CeremonyInitialize(tt.ctx, tt.cfg); !errors.Is(err, tt.want) {
				t.Errorf("expected %v, got %v", tt.want, err)
			}
			if sec.ceremony.initReq != nil {
				t.Error("SDK was called despite the rejection")
			}
		})
	}
}

func TestManager_CeremonyQueries_ReturnSDKValues(t *testing.T) {
	m, sec := covManager(t, ceremonyConfig())
	ctx := context.Background()

	status, err := m.CeremonyStatus(ctx)
	if err != nil || *status != (CeremonyStatusInfo{State: "complete", SPKIPin: "spki-pin"}) {
		t.Errorf("CeremonyStatus = %+v, %v", status, err)
	}

	cc, err := m.BeginClaimCert(ctx, "alice")
	if err != nil || *cc != (CeremonyChallenge{NonceHex: "c0ffee", ExpiresAt: "2026-10-30T00:05:00Z"}) {
		t.Errorf("BeginClaimCert = %+v, %v", cc, err)
	}
	if sec.ceremony.certBeginReq.Username != "alice" {
		t.Errorf("BeginClaimCert sent username %q", sec.ceremony.certBeginReq.Username)
	}

	cert, err := m.CompleteClaimCert(ctx, "alice", "c0ffee", []byte("sig"))
	if err != nil || *cert != (CeremonyClaimCertResult{CertPEM: "officer-pem", CACertPEM: "ca-pem"}) {
		t.Errorf("CompleteClaimCert = %+v, %v", cert, err)
	}
	if r := sec.ceremony.certCompleteReq; r.Username != "alice" || r.NonceHex != "c0ffee" || r.Signature != "sig" {
		t.Errorf("CompleteClaimCert sent %+v", r)
	}

	sc, err := m.BeginClaimShare(ctx, "bob")
	if err != nil || *sc != (CeremonyChallenge{NonceHex: "beef", ExpiresAt: "2026-10-30T00:10:00Z"}) {
		t.Errorf("BeginClaimShare = %+v, %v", sc, err)
	}
	if sec.ceremony.shareBeginReq.Username != "bob" {
		t.Errorf("BeginClaimShare sent username %q", sec.ceremony.shareBeginReq.Username)
	}

	share, err := m.CompleteClaimShare(ctx, "bob", "beef", []byte("sig2"))
	if err != nil || string(share) != `{"index":1}` {
		t.Errorf("CompleteClaimShare = %q, %v", share, err)
	}
	if r := sec.ceremony.shareCompleteReq; r.Username != "bob" || r.NonceHex != "beef" || string(r.Signature) != "sig2" {
		t.Errorf("CompleteClaimShare sent %+v", r)
	}
}

// ceremonyOps names each ceremony call with valid arguments over ctx.
func ceremonyOps() []struct {
	name string
	call func(*Manager, context.Context) error
} {
	return []struct {
		name string
		call func(*Manager, context.Context) error
	}{
		{"CeremonyInitialize", func(m *Manager, ctx context.Context) error {
			_, err := m.CeremonyInitialize(ctx, &CeremonyConfig{Threshold: 2})
			return err
		}},
		{"CeremonyStatus", func(m *Manager, ctx context.Context) error {
			_, err := m.CeremonyStatus(ctx)
			return err
		}},
		{"BeginClaimCert", func(m *Manager, ctx context.Context) error {
			_, err := m.BeginClaimCert(ctx, "alice")
			return err
		}},
		{"CompleteClaimCert", func(m *Manager, ctx context.Context) error {
			_, err := m.CompleteClaimCert(ctx, "alice", "n", []byte("s"))
			return err
		}},
		{"BeginClaimShare", func(m *Manager, ctx context.Context) error {
			_, err := m.BeginClaimShare(ctx, "alice")
			return err
		}},
		{"CompleteClaimShare", func(m *Manager, ctx context.Context) error {
			_, err := m.CompleteClaimShare(ctx, "alice", "n", []byte("s"))
			return err
		}},
	}
}

func TestManager_CeremonyOps_SDKFailures(t *testing.T) {
	for _, op := range ceremonyOps() {
		for _, failClient := range []bool{true, false} {
			name := op.name + "/call"
			if failClient {
				name = op.name + "/client"
			}
			t.Run(name, func(t *testing.T) {
				m, sec := covManager(t, ceremonyConfig())
				injected := &covTransportError{op: op.name}
				if failClient {
					sec.ceremonyErr = injected
				} else {
					sec.ceremony.err = injected
				}
				assertManagerError(t, op.call(m, context.Background()), op.name)
			})
		}
	}
}

func TestManager_CeremonyOps_NilContext(t *testing.T) {
	for _, op := range ceremonyOps() {
		t.Run(op.name, func(t *testing.T) {
			m, _ := covManager(t, ceremonyConfig())
			if err := op.call(m, nil); !errors.Is(err, ErrNilContext) {
				t.Errorf("expected ErrNilContext, got %v", err)
			}
		})
	}
}

func TestManager_ClaimArguments_Rejected(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name string
		call func(*Manager) error
		want error
	}{
		{"BeginClaimCert empty username", func(m *Manager) error {
			_, err := m.BeginClaimCert(ctx, "")
			return err
		}, ErrEmptyUsername},
		{"BeginClaimShare empty username", func(m *Manager) error {
			_, err := m.BeginClaimShare(ctx, "")
			return err
		}, ErrEmptyUsername},
		{"CompleteClaimCert empty username", func(m *Manager) error {
			_, err := m.CompleteClaimCert(ctx, "", "n", []byte("s"))
			return err
		}, ErrEmptyUsername},
		{"CompleteClaimCert empty nonce", func(m *Manager) error {
			_, err := m.CompleteClaimCert(ctx, "alice", "", []byte("s"))
			return err
		}, ErrEmptyNonce},
		{"CompleteClaimCert empty signature", func(m *Manager) error {
			_, err := m.CompleteClaimCert(ctx, "alice", "n", nil)
			return err
		}, ErrEmptySignature},
		{"CompleteClaimShare empty username", func(m *Manager) error {
			_, err := m.CompleteClaimShare(ctx, "", "n", []byte("s"))
			return err
		}, ErrEmptyUsername},
		{"CompleteClaimShare empty nonce", func(m *Manager) error {
			_, err := m.CompleteClaimShare(ctx, "alice", "", []byte("s"))
			return err
		}, ErrEmptyNonce},
		{"CompleteClaimShare empty signature", func(m *Manager) error {
			_, err := m.CompleteClaimShare(ctx, "alice", "n", []byte{})
			return err
		}, ErrEmptySignature},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, sec := covManager(t, ceremonyConfig())
			if err := tt.call(m); !errors.Is(err, tt.want) {
				t.Errorf("expected %v, got %v", tt.want, err)
			}
			c := sec.ceremony
			if c.certBeginReq != nil || c.certCompleteReq != nil || c.shareBeginReq != nil || c.shareCompleteReq != nil {
				t.Error("SDK was called despite the rejection")
			}
		})
	}
}
