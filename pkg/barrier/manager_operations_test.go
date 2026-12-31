package barrier

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
)

// covTransportError is the typed error the fakes below return in place of
// a real SDK transport failure.
type covTransportError struct {
	op string
}

func (e *covTransportError) Error() string { return "fake transport failure: " + e.op }

// covBarrier is a recording fake of the SDK barrier client. It copies each
// secret it receives, because the Manager wipes the request buffer after
// the call returns.
type covBarrier struct {
	quicbaassdk.QRDBBarrierClient
	err error

	secret     string
	shamirReq  quicbaassdk.QRDBBarrierInitializeShamirRequest
	shamirResp *quicbaassdk.QRDBBarrierInitializeShamirResponse
	rekeyReq   quicbaassdk.QRDBBarrierRekeyRequest
	rekeyResp  *quicbaassdk.QRDBBarrierRekeyResponse
	status     *quicbaassdk.QRDBBarrierStatusResponse
}

func (f *covBarrier) BarrierInitialize(_ context.Context, req *quicbaassdk.QRDBBarrierInitializeRequest) error {
	f.secret = string(req.Secret)
	return f.err
}

func (f *covBarrier) BarrierInitializeShamir(_ context.Context, req *quicbaassdk.QRDBBarrierInitializeShamirRequest) (*quicbaassdk.QRDBBarrierInitializeShamirResponse, error) {
	f.secret = string(req.Secret)
	f.shamirReq = *req
	if f.err != nil {
		return nil, f.err
	}
	return f.shamirResp, nil
}

func (f *covBarrier) BarrierUnseal(_ context.Context, req *quicbaassdk.QRDBBarrierUnsealRequest) error {
	f.secret = string(req.Secret)
	return f.err
}

func (f *covBarrier) BarrierRekey(_ context.Context, req *quicbaassdk.QRDBBarrierRekeyRequest) (*quicbaassdk.QRDBBarrierRekeyResponse, error) {
	f.rekeyReq = *req
	if f.err != nil {
		return nil, f.err
	}
	return f.rekeyResp, nil
}

func (f *covBarrier) BarrierStatus(context.Context) (*quicbaassdk.QRDBBarrierStatusResponse, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.status, nil
}

// covSecurity hands out the fakes, or fails to, as the SDK's Security()
// group would.
type covSecurity struct {
	quicbaassdk.SecurityService
	barrier     *covBarrier
	ceremony    *covCeremony
	barrierErr  error
	ceremonyErr error
}

func (s *covSecurity) Barrier() (quicbaassdk.QRDBBarrierClient, error) {
	if s.barrierErr != nil {
		return nil, s.barrierErr
	}
	return s.barrier, nil
}

func (s *covSecurity) Ceremony() (quicbaassdk.QRDBCeremonyClient, error) {
	if s.ceremonyErr != nil {
		return nil, s.ceremonyErr
	}
	return s.ceremony, nil
}

type covSDK struct {
	quicbaassdk.Client
	security *covSecurity
}

func (c covSDK) Security() quicbaassdk.SecurityService { return c.security }

// covManager builds a Manager through NewManager over fresh fakes.
func covManager(t *testing.T, cfg *Config) (*Manager, *covSecurity) {
	t.Helper()
	sec := &covSecurity{barrier: &covBarrier{status: &quicbaassdk.QRDBBarrierStatusResponse{Sealed: true}}, ceremony: &covCeremony{}}
	m, err := NewManager(covSDK{security: sec}, cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return m, sec
}

// assertManagerError checks err is a ManagerError for op wrapping the
// injected transport error.
func assertManagerError(t *testing.T, err error, op string) {
	t.Helper()
	var me *ManagerError
	if !errors.As(err, &me) {
		t.Fatalf("expected *ManagerError, got %T (%v)", err, err)
	}
	if me.Op != op {
		t.Errorf("ManagerError.Op = %q, want %q", me.Op, op)
	}
	var te *covTransportError
	if !errors.As(err, &te) {
		t.Errorf("expected wrapped *covTransportError, got %v", me.Err)
	}
}

func readyOpen(m *Manager) bool {
	select {
	case <-m.ready.Load().ch:
		return true
	default:
		return false
	}
}

func TestNewManager_ValidConfigStartsSealed(t *testing.T) {
	cfg := DefaultConfig()
	m, err := NewManager(covSDK{security: &covSecurity{}}, cfg, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if !m.IsSealed() || m.IsInitialized() {
		t.Errorf("new manager sealed=%v initialized=%v, want sealed and uninitialized", m.IsSealed(), m.IsInitialized())
	}
	if m.Config() != cfg {
		t.Error("Config() does not return the configuration passed in")
	}
	if m.logger == nil {
		t.Error("nil logger was not defaulted")
	}
	if readyOpen(m) {
		t.Error("ready gate open before the barrier was unsealed")
	}
}

func TestNewManager_NilConfigWithSDK(t *testing.T) {
	_, err := NewManager(covSDK{security: &covSecurity{}}, nil, nil)
	if !errors.Is(err, ErrNilConfig) {
		t.Fatalf("expected ErrNilConfig, got %v", err)
	}
	_, err = NewManager(covSDK{security: &covSecurity{}}, &Config{SealStrategy: "rot13"}, nil)
	var ce *ConfigError
	if !errors.As(err, &ce) {
		t.Fatalf("expected *ConfigError for an unknown strategy, got %v", err)
	}
}

func TestManager_Initialize_UnsealsAndOpensGate(t *testing.T) {
	m, sec := covManager(t, DefaultConfig())
	if err := m.Initialize(context.Background(), "hunter2"); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	if sec.barrier.secret != "hunter2" {
		t.Errorf("SDK received secret %q, want %q", sec.barrier.secret, "hunter2")
	}
	if !m.IsInitialized() || m.IsSealed() || !readyOpen(m) {
		t.Errorf("after Initialize initialized=%v sealed=%v ready=%v", m.IsInitialized(), m.IsSealed(), readyOpen(m))
	}
	if err := m.Initialize(context.Background(), "hunter2"); !errors.Is(err, ErrAlreadyInitialized) {
		t.Errorf("second Initialize: expected ErrAlreadyInitialized, got %v", err)
	}
}

func TestManager_InitializeShamir_ReturnsSDKResponse(t *testing.T) {
	m, sec := covManager(t, DefaultConfig())
	want := &quicbaassdk.QRDBBarrierInitializeShamirResponse{}
	sec.barrier.shamirResp = want
	got, err := m.InitializeShamir(context.Background(), "s3cret", 2, 3)
	if err != nil {
		t.Fatalf("InitializeShamir: %v", err)
	}
	if got != want {
		t.Error("InitializeShamir did not return the SDK response")
	}
	req := sec.barrier.shamirReq
	if req.Threshold != 2 || req.TotalShares != 3 || sec.barrier.secret != "s3cret" {
		t.Errorf("SDK request threshold=%d shares=%d secret=%q", req.Threshold, req.TotalShares, sec.barrier.secret)
	}
	if !m.IsInitialized() || m.IsSealed() || !readyOpen(m) {
		t.Errorf("after InitializeShamir initialized=%v sealed=%v ready=%v", m.IsInitialized(), m.IsSealed(), readyOpen(m))
	}
}

func TestManager_Unseal_ClearsSealed(t *testing.T) {
	m, sec := covManager(t, DefaultConfig())
	if err := m.Unseal(context.Background(), "passphrase"); err != nil {
		t.Fatalf("Unseal: %v", err)
	}
	if sec.barrier.secret != "passphrase" {
		t.Errorf("SDK received secret %q", sec.barrier.secret)
	}
	if m.IsSealed() || !readyOpen(m) {
		t.Errorf("after Unseal sealed=%v ready=%v", m.IsSealed(), readyOpen(m))
	}
}

func TestManager_Rekey_ForwardsSplit(t *testing.T) {
	m, sec := covManager(t, DefaultConfig())
	m.sealed.Store(false)
	want := &quicbaassdk.QRDBBarrierRekeyResponse{}
	sec.barrier.rekeyResp = want
	got, err := m.Rekey(context.Background(), 3, 5)
	if err != nil {
		t.Fatalf("Rekey: %v", err)
	}
	if got != want {
		t.Error("Rekey did not return the SDK response")
	}
	if sec.barrier.rekeyReq.Threshold != 3 || sec.barrier.rekeyReq.Total != 5 {
		t.Errorf("SDK request %+v, want threshold 3 total 5", sec.barrier.rekeyReq)
	}
}

func TestManager_Status_ReturnsSDKStatus(t *testing.T) {
	m, sec := covManager(t, DefaultConfig())
	want := &quicbaassdk.QRDBBarrierStatusResponse{}
	sec.barrier.status = want
	got, err := m.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if got != want {
		t.Error("Status did not return the SDK response")
	}
}

// TestManager_BarrierOps_SDKFailures drives every barrier operation into
// both failure points — acquiring the client and the call itself — and
// checks the typed error and that no state changed.
func TestManager_BarrierOps_SDKFailures(t *testing.T) {
	ops := []struct {
		name     string
		unsealed bool
		call     func(*Manager) error
	}{
		{"Initialize", false, func(m *Manager) error { return m.Initialize(context.Background(), "x") }},
		{"InitializeShamir", false, func(m *Manager) error {
			_, err := m.InitializeShamir(context.Background(), "x", 2, 3)
			return err
		}},
		{"Unseal", false, func(m *Manager) error { return m.Unseal(context.Background(), "x") }},
		{"Rekey", true, func(m *Manager) error {
			_, err := m.Rekey(context.Background(), 2, 3)
			return err
		}},
		{"Status", false, func(m *Manager) error {
			_, err := m.Status(context.Background())
			return err
		}},
	}
	for _, op := range ops {
		for _, failClient := range []bool{true, false} {
			name := op.name + "/call"
			if failClient {
				name = op.name + "/client"
			}
			t.Run(name, func(t *testing.T) {
				m, sec := covManager(t, DefaultConfig())
				m.sealed.Store(!op.unsealed)
				injected := &covTransportError{op: op.name}
				if failClient {
					sec.barrierErr = injected
				} else {
					sec.barrier.err = injected
				}
				assertManagerError(t, op.call(m), op.name)
				if m.IsInitialized() || m.IsSealed() == op.unsealed || readyOpen(m) {
					t.Errorf("state changed on failure: initialized=%v sealed=%v ready=%v",
						m.IsInitialized(), m.IsSealed(), readyOpen(m))
				}
			})
		}
	}
}

func TestSecretBytes(t *testing.T) {
	if b := secretBytes(""); b != nil {
		t.Errorf("secretBytes(\"\") = %v, want nil", b)
	}
	if b := secretBytes("abc"); string(b) != "abc" {
		t.Errorf("secretBytes(\"abc\") = %q", b)
	}
}
