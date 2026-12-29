package daemon

import (
	"context"
	"encoding/json"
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
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/mcpwire"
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

// TestLUKSMCP_SlotArgument requires a keyslot index from the caller: slot 0
// is a real keyslot, so a missing or malformed argument must not name it.
func TestLUKSMCP_SlotArgument(t *testing.T) {
	ctx := context.Background()
	backend := newRemoveCountBackend()
	provider, _ := luksTwins(backend, true)

	tools := map[string]func(map[string]interface{}) (interface{}, error){
		"remove": func(args map[string]interface{}) (interface{}, error) {
			return provider.LUKSRemoveKey(ctx, args)
		},
		"test": func(args map[string]interface{}) (interface{}, error) {
			return provider.LUKSTestUnlock(ctx, args)
		},
		"change": func(args map[string]interface{}) (interface{}, error) {
			return provider.LUKSChangePassphrase(ctx, args)
		},
	}
	toolArgs := func() map[string]interface{} {
		return map[string]interface{}{
			"device": "/dev/sda", "confirm": true,
			"old_passphrase": "old", "new_passphrase": "new",
		}
	}
	bad := map[string]interface{}{
		"missing":  nil,
		"string":   "3",
		"fraction": 1.5,
		"negative": float64(-1),
		"overflow": float64(1 << 40),

		"number fraction":          json.Number("1.5"),
		"number rounding up":       json.Number("2.99999999999999999999"),
		"number rounding down":     json.Number("3.00000000000000000001"),
		"number underflow":         json.Number("1e-400"),
		"number exponent":          json.Number("3e0"),
		"number negative":          json.Number("-1"),
		"number negative fraction": json.Number("-0.5"),
		"number overflow":          json.Number("2147483648"),
	}

	for tool, call := range tools {
		for name, slot := range bad {
			t.Run(tool+"/"+name, func(t *testing.T) {
				args := toolArgs()
				if slot != nil {
					args["slot"] = slot
				}
				_, err := call(args)
				if !errors.Is(err, ErrLUKSSlotRequired) || status.Code(err) != codes.InvalidArgument {
					t.Errorf("err = %v (code %v), want ErrLUKSSlotRequired as InvalidArgument", err, status.Code(err))
				}
			})
		}
	}
	if n := backend.calls(); n != 0 || backend.unlock != nil || backend.change != nil {
		t.Fatalf("backend reached without a slot: %d removes, unlock %v, change %v", n, backend.unlock != nil, backend.change != nil)
	}

	for tool, call := range tools {
		args := toolArgs()
		args["slot"] = float64(0)
		if _, err := call(args); err != nil {
			t.Errorf("%s: explicit slot 0: %v", tool, err)
		}
	}
	if n := backend.calls(); n != 1 || backend.unlock == nil || backend.change == nil {
		t.Errorf("explicit slot 0: %d removes, unlock %v, change %v, want each backend call once", n, backend.unlock != nil, backend.change != nil)
	}
}

// TestLUKSMCP_SDKSlotZero names keyslot 0 through the SDK's MCP client and
// the MCP server: each call reaches the backend for that slot.
func TestLUKSMCP_SDKSlotZero(t *testing.T) {
	ctx := context.Background()
	backend := newRemoveCountBackend()
	a := newPhase35MCPClient(t, Phase35Services{LUKS: NewLUKSService(logging.DefaultLogger(), backend, rootYes())})
	client := platformv1.NewLUKSServiceClient(a.Connection())

	if _, err := client.RemoveKey(ctx, &platformv1.LUKSRemoveKeyRequest{Device: "/dev/sda", Slot: 0, Confirm: true}); err != nil {
		t.Errorf("RemoveKey: %v", err)
	}
	if _, err := client.TestUnlock(ctx, &platformv1.LUKSTestUnlockRequest{Device: "/dev/sda", Slot: 0}); err != nil {
		t.Errorf("TestUnlock: %v", err)
	}
	if _, err := client.ChangePassphrase(ctx, &platformv1.LUKSChangePassphraseRequest{
		Device: "/dev/sda", Slot: 0, OldPassphrase: "old", NewPassphrase: "new",
	}); err != nil {
		t.Errorf("ChangePassphrase: %v", err)
	}

	if n := backend.calls(); n != 1 || backend.removes[0].Slot != 0 {
		t.Errorf("removes = %+v, want one of slot 0", backend.removes)
	}
	if backend.unlock == nil || backend.unlock.Slot != 0 {
		t.Errorf("unlock = %+v, want slot 0", backend.unlock)
	}
	if backend.change == nil || backend.change.Slot != 0 {
		t.Errorf("change = %+v, want slot 0", backend.change)
	}
}

// TestLUKSMCP_WireSlotIsNotRounded sends slot tokens a float64 rounds to a
// whole number through the MCP server: none may reach the backend, while a
// whole number does.
func TestLUKSMCP_WireSlotIsNotRounded(t *testing.T) {
	backend := newRemoveCountBackend()
	provider, _ := luksTwins(backend, true)
	tools := map[string]string{
		"platform_luks_remove_key":        "luks:delete",
		"platform_luks_test_unlock":       "luks:read",
		"platform_luks_change_passphrase": "luks:write",
	}
	call := func(t *testing.T, tool, scope string, slot json.Number) mcpwire.JSONRPCResponse {
		return callMCPTool(t, provider, scope, tool, map[string]interface{}{
			"device": "/dev/sda", "slot": slot, "confirm": true,
			"old_passphrase": "old", "new_passphrase": "new",
		})
	}

	for tool, scope := range tools {
		for _, slot := range []json.Number{"2.99999999999999999999", "3.00000000000000000001", "1e-400"} {
			t.Run(tool+"/"+slot.String(), func(t *testing.T) {
				resp := call(t, tool, scope, slot)
				if code := mcpToolErrorCode(t, resp); code != mcpwire.CodeForClass(codes.InvalidArgument) {
					t.Errorf("code = %d (%s), want InvalidArgument", code, resp.Error.Message)
				}
			})
		}
	}
	if n := backend.calls(); n != 0 || backend.unlock != nil || backend.change != nil {
		t.Fatalf("backend reached with a fractional slot: %d removes, unlock %v, change %v", n, backend.unlock, backend.change)
	}

	for tool, scope := range tools {
		mcpToolResult(t, call(t, tool, scope, "3.0"))
	}
	if n := backend.calls(); n != 1 || backend.removes[0].Slot != 3 {
		t.Errorf("removes = %+v, want one of slot 3", backend.removes)
	}
	if backend.unlock == nil || backend.unlock.Slot != 3 || backend.change == nil || backend.change.Slot != 3 {
		t.Errorf("unlock = %+v, change = %+v, want slot 3", backend.unlock, backend.change)
	}
}
