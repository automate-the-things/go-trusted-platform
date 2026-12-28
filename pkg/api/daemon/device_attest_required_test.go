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
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"

	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	wsdevice "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// daemonDeviceService builds the device service from the option list the
// daemon itself uses. The fixture's options come after it and replace only
// the trust anchor and the verdict sink.
func daemonDeviceService(t *testing.T, f *quoteFixture) *DeviceGRPCService {
	t.Helper()
	config := &Config{DeviceService: f.devices, DeviceProfileService: f.profiles}
	opts := append(deviceGRPCOptions(config, NewCAHolder(nil), slog.Default()), f.deviceOptions()...)
	s := NewDeviceGRPCService(f.devices, f.profiles, slog.Default(), opts...)
	s.verifier.now = func() time.Time { return f.now }
	s.challenges.now = func() time.Time { return f.now }
	return s
}

// attestState is everything an evaluated attest may write: the device record,
// the profile with its PCR baseline, and the number of recorded verdicts.
func attestState(t *testing.T, f *quoteFixture) string {
	t.Helper()
	dev, err := f.devices.Get(context.Background(), f.device.ID)
	require.NoError(t, err)
	f.sink.mu.Lock()
	verdicts := len(f.sink.verdicts)
	f.sink.mu.Unlock()
	raw, err := json.Marshal(map[string]any{
		"device":   dev,
		"profile":  f.profiles.profiles[f.profile.ID],
		"verdicts": verdicts,
	})
	require.NoError(t, err)
	return string(raw)
}

func TestDaemonDeviceService_RequiresAChallenge(t *testing.T) {
	f := newQuoteFixture(t)

	t.Run("the option set", func(t *testing.T) {
		assert.True(t, daemonDeviceService(t, f).challengeRequired)
	})

	t.Run("the service of a new daemon", func(t *testing.T) {
		config := DefaultConfig()
		config.SkipIAMValidation = true
		config.EnableGRPCTCP = false
		config.EnableREST = false
		config.EnableQUIC = false
		config.EnableMCP = false
		config.EnableGRPCUDS = true
		config.GRPCSocketPath = t.TempDir() + "/platformd-test.sock"
		config.SocketPath = config.GRPCSocketPath
		config.DeviceService = f.devices
		config.DeviceProfileService = f.profiles
		d, err := New(config)
		require.NoError(t, err)
		require.NotNil(t, d.DeviceGRPCService())
		assert.True(t, d.DeviceGRPCService().challengeRequired)
	})
}

func TestDaemonDeviceAttest_RefusesAMissingChallenge(t *testing.T) {
	ctx := tokenCallerContext("tenant-a")

	// Each transport sends evidence that verifies in every other respect and
	// names no challenge, then checks its own form of InvalidArgument.
	transports := map[string]func(t *testing.T, f *quoteFixture, svc *DeviceGRPCService, evidence []byte){
		"grpc": func(t *testing.T, f *quoteFixture, svc *DeviceGRPCService, evidence []byte) {
			_, err := svc.AttestDevice(ctx, &platformv1.AttestDeviceRequest{
				DeviceId: itoa(f.device.ID),
				Evidence: evidence,
			})
			requireChallengeCode(t, err, codes.InvalidArgument)
			assert.Contains(t, err.Error(), "challenge_id is required")
		},
		"rest": func(t *testing.T, f *quoteFixture, svc *DeviceGRPCService, evidence []byte) {
			router := mux.NewRouter()
			restapi.NewDeviceHandlers(nil, nil, slog.Default(),
				restapi.WithDeviceAttestService(svc)).RegisterRoutes(router)
			raw, err := json.Marshal(restapi.DeviceAttestRequest{Evidence: evidence})
			require.NoError(t, err)
			req := httptest.NewRequest(http.MethodPost,
				"/api/v1/platform/devices/"+itoa(f.device.ID)+"/attest", strings.NewReader(string(raw)))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req.WithContext(ctx))
			assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
			assert.Contains(t, w.Body.String(), "challenge_id is required")
		},
		"webservice": func(t *testing.T, f *quoteFixture, svc *DeviceGRPCService, evidence []byte) {
			h := wsdevice.NewAttestHandler(logging.DefaultLogger(),
				response.NewResponseWriter(logging.DefaultLogger(), nil), svc)
			raw, err := json.Marshal(wsdevice.AttestRequest{Evidence: evidence})
			require.NoError(t, err)
			req := httptest.NewRequest(http.MethodPost,
				"/api/v1/platform/devices/"+itoa(f.device.ID)+"/attest", strings.NewReader(string(raw)))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.HandleAttestDevice(w, mux.SetURLVars(req.WithContext(ctx), map[string]string{"id": itoa(f.device.ID)}))
			assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
			assert.Contains(t, w.Body.String(), "challenge_id is required")
		},
		"quic": func(t *testing.T, f *quoteFixture, svc *DeviceGRPCService, _ []byte) {
			resp := quicAttestWithChallenge(t, ctx, sharedChallengeQUICHandler(t, f, svc), f, []byte("caller-chosen-nonce"), "")
			assert.Equal(t, quicwire.StatusInvalidArgument, resp.Status, "payload: %s", resp.Payload)
			assert.Contains(t, string(resp.Payload), "challenge_id is required")
		},
		"mcp": func(t *testing.T, f *quoteFixture, svc *DeviceGRPCService, evidence []byte) {
			p := NewMCPServiceProvider(&MCPServiceProviderConfig{
				DeviceService:         f.devices,
				DeviceProfileService:  f.profiles,
				VerdictSink:           f.sink,
				AttestChallengeIssuer: attestChallengeIssuerOf(svc),
				Logger:                slog.Default(),
			})
			_, err := p.DeviceAttest(ctx, itoa(f.device.ID), evidence, "")
			requireChallengeCode(t, err, codes.InvalidArgument)
			assert.Contains(t, err.Error(), "challenge_id is required")
		},
	}
	for name, attest := range transports {
		t.Run(name, func(t *testing.T) {
			f := newQuoteFixture(t)
			svc := daemonDeviceService(t, f)
			before := attestState(t, f)

			attest(t, f, svc, f.evidence(t, []byte("caller-chosen-nonce"), goldenPCRs()))
			assert.Equal(t, before, attestState(t, f), "a refused attest must write nothing")

			// The same device attests on an issued challenge, and that does
			// write, so the comparison above can see a change.
			ch := issueChallenge(t, ctx, svc, itoa(f.device.ID))
			resp, err := svc.AttestDevice(ctx, &platformv1.AttestDeviceRequest{
				DeviceId:    itoa(f.device.ID),
				Evidence:    f.evidence(t, ch.GetNonce(), goldenPCRs()),
				ChallengeId: ch.GetChallengeId(),
			})
			require.NoError(t, err)
			assert.True(t, resp.GetVerified(), resp.GetMessage())
			assert.NotEqual(t, before, attestState(t, f))
		})
	}
}
