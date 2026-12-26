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

package daemon

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

const (
	luksTestWriteTimeout = 50 * time.Millisecond
	luksTestSlowReply    = 4 * luksTestWriteTimeout
)

// slowLUKSBackend answers every keyslot operation only after the write timeout
// of the test server has passed, as a wait for a touch does.
type slowLUKSBackend struct {
	luksWireBackend
}

func (b *slowLUKSBackend) EnrollPassphrase(ctx context.Context, req *LUKSEnrollPassphraseRequest) (*LUKSEnrollPassphraseResult, error) {
	time.Sleep(luksTestSlowReply)
	return b.luksWireBackend.EnrollPassphrase(ctx, req)
}

func (b *slowLUKSBackend) EnrollFIDO2(ctx context.Context, req *LUKSEnrollFIDO2Request) (*LUKSEnrollFIDO2Result, error) {
	time.Sleep(luksTestSlowReply)
	return b.luksWireBackend.EnrollFIDO2(ctx, req)
}

func (b *slowLUKSBackend) EnrollTPM(ctx context.Context, req *LUKSEnrollTPMRequest) (*LUKSEnrollTPMResult, error) {
	time.Sleep(luksTestSlowReply)
	return b.luksWireBackend.EnrollTPM(ctx, req)
}

func (b *slowLUKSBackend) EnrollRecovery(ctx context.Context, req *LUKSEnrollRecoveryRequest) (*LUKSEnrollRecoveryResult, error) {
	time.Sleep(luksTestSlowReply)
	return b.luksWireBackend.EnrollRecovery(ctx, req)
}

func (b *slowLUKSBackend) RemoveKey(ctx context.Context, req *LUKSRemoveKeyRequest) error {
	time.Sleep(luksTestSlowReply)
	return b.luksWireBackend.RemoveKey(ctx, req)
}

func (b *slowLUKSBackend) TestUnlock(ctx context.Context, req *LUKSTestUnlockRequest) (bool, error) {
	time.Sleep(luksTestSlowReply)
	return b.luksWireBackend.TestUnlock(ctx, req)
}

func (b *slowLUKSBackend) ChangePassphrase(ctx context.Context, req *LUKSChangePassphraseRequest) error {
	time.Sleep(luksTestSlowReply)
	return b.luksWireBackend.ChangePassphrase(ctx, req)
}

// TestLUKSREST_ReplyOutlivesWriteTimeout proves that a keyslot operation that
// takes longer than the write timeout of the server still answers its caller.
func TestLUKSREST_ReplyOutlivesWriteTimeout(t *testing.T) {
	s := newTestRESTServerForPhase35(t)
	svc := NewLUKSService(logging.DefaultLogger(), &slowLUKSBackend{}, rootYes())
	mustMountS6(t, s.SetLUKSService(svc, s6RESTGuard()))
	srv := httptest.NewUnstartedServer(s.applyMiddleware(s.router))
	srv.Config.WriteTimeout = luksTestWriteTimeout
	srv.Start()
	t.Cleanup(srv.Close)

	for _, tc := range []struct {
		path string
		body string
		want string
	}{
		{"enroll/passphrase", `{"device":"/dev/sda1","existing_passphrase":"e","new_passphrase":"n"}`, `"Slot":1`},
		{"enroll/fido2", `{"device":"/dev/sda1","existing_passphrase":"e","credential_id":"c"}`, "fido2-tok"},
		{"enroll/tpm", `{"device":"/dev/sda1","existing_passphrase":"e","pcrs":[7]}`, "tpm-tok"},
		{"enroll/recovery", `{"device":"/dev/sda1","existing_passphrase":"e"}`, "recovery-key-1"},
		{"keys/remove", `{"device":"/dev/sda1","slot":1,"confirm":true}`, `"removed":true`},
		{"keys/test-unlock", `{"device":"/dev/sda1","slot":1}`, `"unlocked":true`},
		{"passphrase/change", `{"device":"/dev/sda1","slot":1,"old_passphrase":"o","new_passphrase":"n"}`, `"changed":true`},
	} {
		t.Run(tc.path, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/api/v1/luks/"+tc.path, strings.NewReader(tc.body))
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+s6OperatorToken)
			resp, err := srv.Client().Do(req)
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
			require.Contains(t, string(body), tc.want)
		})
	}
}

// deadlineErrWriter is a writer whose write deadline cannot be moved.
type deadlineErrWriter struct {
	*httptest.ResponseRecorder
	err error
}

func (w deadlineErrWriter) SetWriteDeadline(time.Time) error { return w.err }

// TestLUKSREST_LongReplyServesWithoutDeadline proves that a deadline that
// cannot be moved never stops the operation, and is logged unless the writer
// has no deadline at all.
func TestLUKSREST_LongReplyServesWithoutDeadline(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		logged bool
	}{
		{"no deadline", http.ErrNotSupported, false},
		{"deadline refused", errors.New("deadline refused"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var log bytes.Buffer
			svc := NewLUKSService(logging.NewLogger(slog.LevelDebug, &log), &luksWireBackend{}, rootYes())
			h := newLUKSRESTHandlers(svc)
			w := deadlineErrWriter{httptest.NewRecorder(), tc.err}
			req := httptest.NewRequest(http.MethodPost, "/luks/keys/remove",
				strings.NewReader(`{"device":"/dev/sda1","slot":1,"confirm":true}`))

			h.longReply(h.removeKey)(w, req)

			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			require.Contains(t, w.Body.String(), `"removed":true`)
			if tc.logged {
				require.Contains(t, log.String(), tc.err.Error())
			} else {
				require.Empty(t, log.String())
			}
		})
	}
}
