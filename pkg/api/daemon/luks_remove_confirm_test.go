package daemon

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// removeCountBackend counts RemoveKey calls so a test can prove the
// backend is never reached without confirm and reached once with it.
type removeCountBackend struct {
	*luksWireBackend
	mu      sync.Mutex
	removes []LUKSRemoveKeyRequest
}

func newRemoveCountBackend() *removeCountBackend {
	return &removeCountBackend{luksWireBackend: &luksWireBackend{}}
}

func (b *removeCountBackend) RemoveKey(_ context.Context, req *LUKSRemoveKeyRequest) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.removes = append(b.removes, *req)
	return nil
}

func (b *removeCountBackend) calls() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.removes)
}

func TestLUKSGRPC_RemoveKeyRequiresConfirm(t *testing.T) {
	backend := newRemoveCountBackend()
	_, grpcSvc := luksTwins(backend, true)

	_, err := grpcSvc.RemoveKey(context.Background(), &platformv1.LUKSRemoveKeyRequest{Device: "/dev/sda", Slot: 3})
	if st, _ := status.FromError(err); st.Code() != codes.InvalidArgument || st.Message() != ErrLUKSConfirmRequired.Error() {
		t.Fatalf("no confirm: err = %v, want InvalidArgument %q", err, ErrLUKSConfirmRequired)
	}
	if n := backend.calls(); n != 0 {
		t.Fatalf("backend reached %d times without confirm", n)
	}

	if _, err := grpcSvc.RemoveKey(context.Background(), &platformv1.LUKSRemoveKeyRequest{Device: "/dev/sda", Slot: 3, Confirm: true}); err != nil {
		t.Fatalf("confirm: err = %v", err)
	}
	if n := backend.calls(); n != 1 {
		t.Errorf("backend reached %d times with confirm, want 1", n)
	}
}

func TestLUKSREST_RemoveKeyRequiresConfirm(t *testing.T) {
	backend := newRemoveCountBackend()
	svc := NewLUKSService(logging.DefaultLogger(), backend, rootYes())
	s := newTestRESTServerForPhase35(t)
	mustMountS6(t, s.SetLUKSService(svc, s6RESTGuard()))

	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/luks/keys/remove", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+s6OperatorToken)
		rec := httptest.NewRecorder()
		s.router.ServeHTTP(rec, req)
		return rec
	}

	for _, body := range []string{
		`{"device":"/dev/sda","slot":3}`,
		`{"device":"/dev/sda","slot":3,"confirm":false}`,
	} {
		rec := post(body)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), ErrLUKSConfirmRequired.Error()) {
			t.Errorf("%s: status=%d body=%s, want 400 with %q", body, rec.Code, rec.Body.String(), ErrLUKSConfirmRequired)
		}
	}
	if n := backend.calls(); n != 0 {
		t.Fatalf("backend reached %d times without confirm", n)
	}

	if rec := post(`{"device":"/dev/sda","slot":3,"confirm":true}`); rec.Code != http.StatusOK {
		t.Fatalf("confirm: status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	if n := backend.calls(); n != 1 {
		t.Errorf("backend reached %d times with confirm, want 1", n)
	}
}

func TestLUKSQUIC_RemoveKeyRequiresConfirm(t *testing.T) {
	backend := newRemoveCountBackend()
	h := &luksQUICHandlers{service: NewLUKSService(logging.DefaultLogger(), backend, rootYes())}

	payload, err := quicwire.EncodePayload(&quicwire.LUKSRemoveKeyReq{Device: "/dev/sda", Slot: 3})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	resp := h.removeKey(context.Background(), payload)
	if resp.Status != quicwire.StatusInvalidArgument || string(resp.Payload) != ErrLUKSConfirmRequired.Error() {
		t.Fatalf("no confirm: status=%#x payload=%q, want InvalidArgument %q", resp.Status, resp.Payload, ErrLUKSConfirmRequired)
	}
	if n := backend.calls(); n != 0 {
		t.Fatalf("backend reached %d times without confirm", n)
	}

	payload, err = quicwire.EncodePayload(&quicwire.LUKSRemoveKeyReq{Device: "/dev/sda", Slot: 3, Confirm: true})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if resp := h.removeKey(context.Background(), payload); resp.Status != quicwire.StatusOK {
		t.Fatalf("confirm: status=%#x payload=%q, want OK", resp.Status, resp.Payload)
	}
	if n := backend.calls(); n != 1 {
		t.Errorf("backend reached %d times with confirm, want 1", n)
	}
}

func TestLUKSMCP_RemoveKeyRequiresConfirm(t *testing.T) {
	backend := newRemoveCountBackend()
	provider, _ := luksTwins(backend, true)

	_, err := provider.LUKSRemoveKey(context.Background(), map[string]interface{}{"device": "/dev/sda", "slot": float64(3)})
	if !errors.Is(err, ErrLUKSConfirmRequired) || status.Code(err) != codes.InvalidArgument {
		t.Fatalf("no confirm: err = %v (code %v), want ErrLUKSConfirmRequired as InvalidArgument", err, status.Code(err))
	}
	if n := backend.calls(); n != 0 {
		t.Fatalf("backend reached %d times without confirm", n)
	}

	if _, err := provider.LUKSRemoveKey(context.Background(), map[string]interface{}{"device": "/dev/sda", "slot": float64(3), "confirm": true}); err != nil {
		t.Fatalf("confirm: err = %v", err)
	}
	if n := backend.calls(); n != 1 {
		t.Errorf("backend reached %d times with confirm, want 1", n)
	}
}
