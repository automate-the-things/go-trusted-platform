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

package configdelivery

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	devicewire "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
)

const disklessTestKey = "b3ZlcmxheS1wcml2YXRlLWtleQ=="

// fixedProfile resolves every device to one profile.
type fixedProfile struct{ profile *entities.DeviceProfile }

func (f fixedProfile) FindConfigForDevice(context.Context, string, string) (*entities.DeviceProfile, error) {
	return f.profile, nil
}

func (f fixedProfile) Get(context.Context, uint64) (*entities.DeviceProfile, error) {
	return f.profile, nil
}

// oneLeafChecker accepts one leaf for one profile; fault replaces its answer.
type oneLeafChecker struct {
	leaf      *x509.Certificate
	profileID uint64
	fault     error
}

func (c oneLeafChecker) CheckProfileIDevID(_ context.Context, leaf *x509.Certificate, profile *entities.DeviceProfile) error {
	if c.fault != nil {
		return c.fault
	}
	if leaf != c.leaf || profile.ID != c.profileID {
		return devicewire.ErrBootRefused{Serial: "SN-1", Reason: "not the recorded IDevID"}
	}
	return nil
}

func disklessService(t *testing.T, config any, checker RecordedIDevIDChecker, logger *logging.Logger) *Service {
	t.Helper()
	requireEK := false
	svc, err := NewService(ServiceParams{
		ProfileService: fixedProfile{&entities.DeviceProfile{ID: 1, Config: config}},
		RequireEKMatch: &requireEK,
		IDevIDChecker:  checker,
		Logger:         logger,
	})
	require.NoError(t, err)
	return svc
}

func disklessRequest(t *testing.T, svc *Service, leaf *x509.Certificate) *ConfigRequest {
	t.Helper()
	nonce, err := svc.IssueNonce()
	require.NoError(t, err)
	return &ConfigRequest{
		EKSerial: "ek-1",
		EABKeyID: "eab-1",
		EABHMAC:  "aG1hYw==",
		Nonce:    nonce,
		PeerLeaf: leaf,
	}
}

// disklessConfigs is one diskless document in each form a profile holds it.
func disklessConfigs() map[string]any {
	type overlay struct {
		PrivateKey string `json:"private_key"`
	}
	type document struct {
		DisklessNBD *overlay `json:"diskless_nbd"`
	}
	return map[string]any{
		"map":         map[string]any{"diskless_nbd": map[string]any{"private_key": disklessTestKey}},
		"raw message": json.RawMessage(`{"diskless_nbd":{"private_key":"` + disklessTestKey + `"}}`),
		"struct":      document{DisklessNBD: &overlay{PrivateKey: disklessTestKey}},
		"other case":  map[string]any{"Diskless_NBD": map[string]any{"private_key": disklessTestKey}},
	}
}

func TestResolveConfig_DisklessNeedsRecordedIDevID(t *testing.T) {
	logger := logging.NewLogger(slog.LevelError, nil)
	recorded := &x509.Certificate{Raw: []byte("recorded")}
	other := &x509.Certificate{Raw: []byte("other")}
	checker := oneLeafChecker{leaf: recorded, profileID: 1}

	for form, config := range disklessConfigs() {
		t.Run(form, func(t *testing.T) {
			for name, tt := range map[string]struct {
				checker RecordedIDevIDChecker
				leaf    *x509.Certificate
			}{
				"no leaf":                 {checker: checker},
				"no checker":              {leaf: recorded},
				"a leaf that is refused":  {checker: checker, leaf: other},
				"another device's leaf":   {checker: oneLeafChecker{leaf: recorded, profileID: 2}, leaf: recorded},
				"neither leaf nor checks": {},
			} {
				t.Run(name, func(t *testing.T) {
					svc := disklessService(t, config, tt.checker, logger)
					resp, pending, err := svc.ResolveConfig(context.Background(), disklessRequest(t, svc, tt.leaf))
					require.ErrorIs(t, err, ErrRecordedIDevIDRequired{})
					assert.NotContains(t, err.Error(), "SN-1", "the refusal names no device")
					assert.Nil(t, resp)
					assert.Nil(t, pending)
				})
			}
			t.Run("the recorded leaf", func(t *testing.T) {
				svc := disklessService(t, config, checker, logger)
				resp, _, err := svc.ResolveConfig(context.Background(), disklessRequest(t, svc, recorded))
				require.NoError(t, err)
				assert.Equal(t, config, resp.Config)
			})
		})
	}

	t.Run("a checker fault is not a refusal", func(t *testing.T) {
		fault := errors.New("store is down")
		svc := disklessService(t, disklessConfigs()["map"], oneLeafChecker{fault: fault}, logger)
		resp, _, err := svc.ResolveConfig(context.Background(), disklessRequest(t, svc, recorded))
		require.ErrorIs(t, err, fault)
		assert.NotErrorIs(t, err, ErrRecordedIDevIDRequired{})
		assert.Nil(t, resp)
	})
	t.Run("a configuration that cannot be encoded is refused", func(t *testing.T) {
		svc := disklessService(t, map[string]any{"bad": make(chan int)}, nil, logger)
		_, _, err := svc.ResolveConfig(context.Background(), disklessRequest(t, svc, nil))
		require.ErrorIs(t, err, ErrRecordedIDevIDRequired{})
	})
	for name, config := range map[string]any{
		"map":         map[string]any{"hostname": "node-1"},
		"raw message": json.RawMessage(`{"hostname":"node-1","diskless_nbd":null}`),
		"struct": struct {
			Hostname string `json:"hostname"`
		}{"node-1"},
		"none": nil,
	} {
		t.Run("no diskless object needs no leaf: "+name, func(t *testing.T) {
			svc := disklessService(t, config, nil, logger)
			resp, _, err := svc.ResolveConfig(context.Background(), disklessRequest(t, svc, nil))
			require.NoError(t, err)
			assert.Equal(t, config, resp.Config)
		})
	}
}

func TestPollSession_DisklessRefused(t *testing.T) {
	logger := logging.NewLogger(slog.LevelError, nil)
	for form, config := range disklessConfigs() {
		t.Run(form, func(t *testing.T) {
			svc := disklessService(t, config, oneLeafChecker{profileID: 1}, logger)
			session := svc.CreateSession("ek-1", "")
			require.NoError(t, svc.FulfillSession(context.Background(), session.ID, 1))

			resp, err := svc.PollSession(context.Background(), session.ID)
			require.ErrorIs(t, err, ErrRecordedIDevIDRequired{})
			assert.Nil(t, resp)

			handler, err := NewHandler(HandlerParams{
				Service: svc, ResponseWriter: response.NewResponseWriter(logger, nil), Logger: logger})
			require.NoError(t, err)
			req := mux.SetURLVars(httptest.NewRequest(http.MethodGet, "/poll", nil), map[string]string{"sessionID": session.ID})
			rec := httptest.NewRecorder()
			handler.PollSession(rec, req)
			assert.Equal(t, http.StatusForbidden, rec.Code)
			assert.NotContains(t, rec.Body.String(), disklessTestKey)
		})
	}
}

// TestFetchConfig_DisklessLeafAndLog: the handler takes the leaf from the
// verified chain only, never from the certificates the client sent or from the
// body, and the delivered key reaches the client but not the log.
func TestFetchConfig_DisklessLeafAndLog(t *testing.T) {
	recorded := &x509.Certificate{Raw: []byte("recorded")}
	var logs bytes.Buffer
	logger := logging.NewLogger(slog.LevelDebug, &logs)
	svc := disklessService(t, disklessConfigs()["map"], oneLeafChecker{leaf: recorded, profileID: 1}, logger)
	handler, err := NewHandler(HandlerParams{
		Service: svc, ResponseWriter: response.NewResponseWriter(logger, nil), Logger: logger})
	require.NoError(t, err)

	fetch := func(state *tls.ConnectionState) *httptest.ResponseRecorder {
		body, err := json.Marshal(disklessRequest(t, svc, recorded))
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/provisioning/config", bytes.NewReader(body))
		req.TLS = state
		rec := httptest.NewRecorder()
		handler.FetchConfig(rec, req)
		return rec
	}

	sent := []*x509.Certificate{recorded}
	for name, state := range map[string]*tls.ConnectionState{
		"no TLS":                 nil,
		"no certificate":         {},
		"unverified certificate": {PeerCertificates: sent},
	} {
		t.Run(name, func(t *testing.T) {
			rec := fetch(state)
			assert.Equal(t, http.StatusForbidden, rec.Code)
			assert.NotContains(t, rec.Body.String(), disklessTestKey)
		})
	}

	rec := fetch(&tls.ConnectionState{PeerCertificates: sent, VerifiedChains: [][]*x509.Certificate{sent}})
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), disklessTestKey, "the node gets its key")
	assert.Contains(t, logs.String(), "status: 200", "the response is logged")
	assert.NotContains(t, logs.String(), disklessTestKey, "the log does not hold the key")
}
