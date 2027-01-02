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

package provision

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/provisioning/configdelivery"
	devicews "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/router"
)

// =============================================================================
// Interactive Command Tests
// =============================================================================

func TestNewInteractiveCommand(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{OutputFormat: cli.OutputFormatJSON}
	}

	cmd := newInteractiveCommand(getFlags)

	require.NotNil(t, cmd)
	assert.Equal(t, "interactive", cmd.Use)
	assert.Equal(t, "Interactive QR provisioning", cmd.Short)

	// Verify all flags exist
	for _, flagName := range []string{"server-url", "ek-serial", "mac", "eab-kid", "eab-hmac", "output", "timeout"} {
		flag := cmd.Flag(flagName)
		require.NotNil(t, flag, "flag %s should exist", flagName)
	}

	// Verify timeout default
	timeoutFlag := cmd.Flag("timeout")
	assert.Equal(t, "600", timeoutFlag.DefValue)
}

func TestNewInteractiveCommand_InvalidTimeout(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{OutputFormat: cli.OutputFormatJSON}
	}

	cmd := newInteractiveCommand(getFlags)
	cmd.SetArgs([]string{
		"--server-url", "https://platform:8443",
		"--ek-serial", "EK-123",
		"--mac", "00:11:22:33:44:55",
		"--eab-kid", "kid",
		"--eab-hmac", "hmac",
		"--output", "/tmp/test.yaml",
		"--timeout", "0",
	})

	err := cmd.Execute()
	require.Error(t, err)

	var timeoutErr ErrInvalidTimeout
	require.ErrorAs(t, err, &timeoutErr)
}

// =============================================================================
// GenerateQRText Tests
// =============================================================================

func TestGenerateQRText(t *testing.T) {
	url := "https://platform:8443/provision/session-abc123"
	text := generateQRText(url, 0)

	assert.Contains(t, text, "DEVICE PROVISIONING")
	assert.Contains(t, text, url)
	assert.Contains(t, text, "Open this URL to provision the device")
}

func TestGenerateQRText_EmptyURL(t *testing.T) {
	text := generateQRText("", 0)

	assert.Contains(t, text, "DEVICE PROVISIONING")
	// Should still have the structure even with empty URL
	assert.Contains(t, text, "Open this URL")
}

func TestGenerateQRText_LongURL(t *testing.T) {
	url := "https://very-long-hostname.example.com:8443/api/v1/provisioning/session/a-very-long-session-identifier-that-is-uuid-based"
	text := generateQRText(url, 0)

	assert.Contains(t, text, url)
}

// =============================================================================
// PollForConfig Tests
// =============================================================================

func TestPollForConfig_ContextCancellation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		resp := configdelivery.ConfigResponse{Status: statusPending}
		writeAnswer(t, w, resp)
	}))
	defer server.Close()

	// Use a very short context timeout so the poll loop exits quickly
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	t.Cleanup(cancel)

	tmpDir := t.TempDir()
	outputPath := filepath.Join(tmpDir, "config.yaml")

	err := pollForConfig(ctx, server.Client(), server.URL, "session-timeout", outputPath, 1)
	require.Error(t, err)

	var timeoutErr ErrPollTimeout
	require.ErrorAs(t, err, &timeoutErr)
	assert.Equal(t, "session-timeout", timeoutErr.SessionID)
}

func TestPollForConfig_FulfilledAfterPolling(t *testing.T) {
	var pollCount atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		count := pollCount.Add(1)

		if count >= 2 {
			// Fulfilled on second poll
			resp := configdelivery.ConfigResponse{
				Status: statusOK,
				Config: "platform:\n  provisioned: true\n",
			}
			writeAnswer(t, w, resp)
			return
		}

		// Still pending
		resp := configdelivery.ConfigResponse{Status: statusPending}
		writeAnswer(t, w, resp)
	}))
	defer server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)

	tmpDir := t.TempDir()
	outputPath := filepath.Join(tmpDir, "config.yaml")

	// Override poll interval to 100ms for faster testing
	// We test via pollForConfig which uses the ticker internally.
	// Since pollIntervalSeconds is 5s, we use a shorter context and test
	// the cancellation path instead. For the fulfillment test, we call
	// pollSession directly and then writeConfigToFile.

	// Test the individual components instead of the full loop to avoid
	// waiting for the 5-second ticker interval in unit tests.
	pollResp, err := pollSession(ctx, server.Client(), server.URL, "session-fulfill")
	require.NoError(t, err)
	assert.Equal(t, statusPending, pollResp.Status)

	// Second poll should return OK
	pollResp2, err := pollSession(ctx, server.Client(), server.URL, "session-fulfill")
	require.NoError(t, err)
	assert.Equal(t, statusOK, pollResp2.Status)
	assert.Contains(t, pollResp2.Config, "provisioned: true")

	// Write the config
	err = writeConfig(pollResp2, outputPath)
	require.NoError(t, err)
}

// =============================================================================
// Error Type Tests
// =============================================================================

// errNoProfile is what the fake resolver answers for an unknown profile ID.
type errNoProfile struct{}

func (errNoProfile) Error() string { return "no such profile" }

// fakeProfiles resolves the one profile the test service knows. A device
// finds it by EK serial only when matched is set; otherwise it is unknown and
// the service opens a session.
type fakeProfiles struct {
	profile *entities.DeviceProfile
	matched bool
}

func (f *fakeProfiles) FindConfigForDevice(_ context.Context, ekSerial, mac string) (*entities.DeviceProfile, error) {
	if f.matched && ekSerial == f.profile.EKSerial {
		return f.profile, nil
	}
	return nil, device.ErrNoMatchingConfig{EKSerial: ekSerial, MAC: mac}
}

func (f *fakeProfiles) Get(_ context.Context, id uint64) (*entities.DeviceProfile, error) {
	if id == f.profile.ID {
		return f.profile, nil
	}
	return nil, errNoProfile{}
}

// servedRoutes is the platform's own config-delivery service behind the
// routes the platform registers for a device, and the route templates that
// answered.
type servedRoutes struct {
	url     string
	service *configdelivery.Service

	mu        sync.Mutex
	templates []string
}

func (s *servedRoutes) answered() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.templates)
}

func serveMachineRoutes(t *testing.T, profiles configdelivery.ProfileResolver, baseURL string) *servedRoutes {
	t.Helper()
	logger := logging.DefaultLogger()
	svc, err := configdelivery.NewService(configdelivery.ServiceParams{
		ProfileService: profiles,
		BaseURL:        baseURL,
		Logger:         logger,
	})
	require.NoError(t, err)
	handler, err := configdelivery.NewHandler(configdelivery.HandlerParams{
		Service:        svc,
		ResponseWriter: response.NewResponseWriter(logger, nil),
		Logger:         logger,
	})
	require.NoError(t, err)
	// The router requires the two CRUD handlers; no machine-facing route
	// calls them.
	deviceRouter, err := router.NewDeviceRouter(nil, nil,
		struct{ devicews.DeviceCRUDHandler }{}, struct{ devicews.TemplateCRUDHandler }{}, handler, nil)
	require.NoError(t, err)

	served := &servedRoutes{service: svc}
	root := mux.NewRouter()
	api := root.PathPrefix("/api/v1").Subrouter()
	deviceRouter.RegisterMachineFacingRoutes(api)
	api.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			template, templateErr := mux.CurrentRoute(r).GetPathTemplate()
			if templateErr != nil {
				t.Errorf("path template: %v", templateErr)
			}
			served.mu.Lock()
			served.templates = append(served.templates, template)
			served.mu.Unlock()
			next.ServeHTTP(w, r)
		})
	})
	srv := httptest.NewServer(root)
	t.Cleanup(srv.Close)
	served.url = srv.URL
	return served
}

func servedFlags(t *testing.T, serverURL string) *provisionFlags {
	t.Helper()
	return &provisionFlags{
		serverURL: serverURL,
		ekSerial:  "EK-1095",
		mac:       "00:11:22:33:44:55",
		eabKID:    "kid",
		eabHMAC:   "hmac",
		output:    filepath.Join(t.TempDir(), "config.yaml"),
		timeout:   30,
	}
}

// deliveredProfile carries numbers and a list, which a rewrite from JSON to
// YAML can damage.
func deliveredProfile() *entities.DeviceProfile {
	return &entities.DeviceProfile{
		ID:       42,
		EKSerial: "EK-1095",
		Config: map[string]any{
			"platform": map[string]any{"hostname": "node-1095", "mtu": 9000, "quota": 100000000},
			"dns":      []any{"192.0.2.53"},
		},
	}
}

const deliveredYAML = "dns: [192.0.2.53]\nplatform: {hostname: node-1095, mtu: 9000, quota: 100000000}\n"

func TestInteractive_PollsTheServedRoute(t *testing.T) {
	served := serveMachineRoutes(t, &fakeProfiles{profile: deliveredProfile()}, "https://cp.example.com:8443")
	flags := servedFlags(t, served.url)

	type result struct {
		out string
		err error
	}
	done := make(chan result, 1)
	go func() {
		out, err := captureStdout(t, func() error { return runInteractive(flags) })
		done <- result{out, err}
	}()

	var sessionID string
	require.Eventually(t, func() bool {
		sessions := served.service.ListSessions()
		if len(sessions) == 1 {
			sessionID = sessions[0].ID
		}
		return sessionID != ""
	}, 10*time.Second, 10*time.Millisecond, "the command opens a session")
	require.NoError(t, served.service.FulfillSession(context.Background(), sessionID, 42))

	got := <-done
	require.NoError(t, got.err)
	assert.Equal(t, "/api/v1/provisioning/sessions/{sessionID}/poll", served.answered()[len(served.answered())-1])

	sessionURL := "https://cp.example.com:8443/api/v1/provisioning/sessions/" + sessionID
	assert.Equal(t, sessionURL, readQR(t, drawnModules(t, got.out)), "the code holds the session's URL and nothing else")
	assert.Contains(t, got.out, sessionURL)
	assert.NotContains(t, got.out, flags.eabHMAC)

	written, err := os.ReadFile(flags.output)
	require.NoError(t, err)
	assert.YAMLEq(t, deliveredYAML, string(written))
	assert.Contains(t, string(written), "quota: 100000000", "a whole number stays one")
}

func TestInteractive_PresentsTheEKCertificate(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1095),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	profile := deliveredProfile()
	profile.EKCert = string(certPEM)
	served := serveMachineRoutes(t, &fakeProfiles{profile: profile, matched: true}, "")

	files := map[string][]byte{"PEM": certPEM, "DER": der}
	for name, run := range configFlows964 {
		for format, content := range files {
			t.Run(name+"/"+format, func(t *testing.T) {
				flags := servedFlags(t, served.url)
				flags.ekCert = filepath.Join(t.TempDir(), "ek")
				require.NoError(t, os.WriteFile(flags.ekCert, content, 0600))

				_, err := captureStdout(t, func() error { return run(flags) })
				require.NoError(t, err)
				written, err := os.ReadFile(flags.output)
				require.NoError(t, err)
				assert.YAMLEq(t, deliveredYAML, string(written))
			})
		}

		t.Run(name+"/not presented", func(t *testing.T) {
			_, err := captureStdout(t, func() error { return run(servedFlags(t, served.url)) })
			var refused ErrUnexpectedStatus
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, http.StatusForbidden, refused.StatusCode)
		})

		t.Run(name+"/unreadable", func(t *testing.T) {
			for _, content := range [][]byte{nil, []byte("not a certificate")} {
				flags := servedFlags(t, served.url)
				flags.ekCert = filepath.Join(t.TempDir(), "ek")
				if content != nil {
					require.NoError(t, os.WriteFile(flags.ekCert, content, 0600))
				}
				_, err := captureStdout(t, func() error { return run(flags) })
				var invalid ErrEKCertInvalid
				require.ErrorAs(t, err, &invalid)
				assert.Equal(t, flags.ekCert, invalid.Path)
			}
		})
	}
}

// A server with no public address configured answers a path; the operator's
// phone needs the whole address.
func TestSessionURL_PathResolvesAgainstTheServer(t *testing.T) {
	const path = "/api/v1/provisioning/sessions/s-1"
	for _, tt := range []struct{ server, answered, want string }{
		{"https://cp.example.com:8443", path, "https://cp.example.com:8443" + path},
		{"https://cp.example.com:8443/", path, "https://cp.example.com:8443" + path},
		{"https://192.0.2.1:8443", "https://cp.example.com" + path, "https://cp.example.com" + path},
	} {
		got, err := sessionURL(tt.server, tt.answered)
		require.NoError(t, err)
		assert.Equal(t, tt.want, got)
	}

	_, err := sessionURL("https://cp.example.com", "https://cp.example.com/\x1b[2J")
	var invalid ErrSessionURLInvalid
	require.ErrorAs(t, err, &invalid)
}

// A configuration is JSON on the wire and YAML in the file: strings that look
// like another type stay strings, and a long one, such as a certificate chain,
// is kept whole.
func TestDecodeConfig_KeepsEveryValue(t *testing.T) {
	want := map[string]any{
		"answer": "yes",
		"port":   "8443",
		"mtu":    9000,
		"chain":  strings.Repeat("line <&> \"of\" text\n", 500),
		"list":   []any{map[string]any{"on": true, "none": nil}, "a: b", "#c"},
	}
	payload, err := json.Marshal(configdelivery.ConfigResponse{Config: want, Status: statusOK})
	require.NoError(t, err)

	answer, err := decodeConfig(payload)
	require.NoError(t, err)
	text, ok := answer.Config.(string)
	require.True(t, ok)
	var got map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(text), &got))
	assert.Equal(t, want, got)
}

func TestErrServerURLRequired(t *testing.T) {
	err := ErrServerURLRequired{}
	assert.Equal(t, "provision: --server-url is required", err.Error())
}

func TestErrEKSerialRequired(t *testing.T) {
	err := ErrEKSerialRequired{}
	assert.Equal(t, "provision: --ek-serial is required", err.Error())
}

func TestErrMACRequired(t *testing.T) {
	err := ErrMACRequired{}
	assert.Equal(t, "provision: --mac is required", err.Error())
}

func TestErrEABKIDRequired(t *testing.T) {
	err := ErrEABKIDRequired{}
	assert.Equal(t, "provision: --eab-kid is required", err.Error())
}

func TestErrEABHMACRequired(t *testing.T) {
	err := ErrEABHMACRequired{}
	assert.Equal(t, "provision: --eab-hmac is required", err.Error())
}

func TestErrOutputRequired(t *testing.T) {
	err := ErrOutputRequired{}
	assert.Equal(t, "provision: --output is required", err.Error())
}

func TestErrNonceFetchFailed(t *testing.T) {
	cause := assert.AnError
	err := ErrNonceFetchFailed{URL: "https://example.com/nonce", Cause: cause}
	assert.Contains(t, err.Error(), "https://example.com/nonce")
	assert.ErrorIs(t, err, cause)
}

func TestErrConfigRequestFailed(t *testing.T) {
	cause := assert.AnError
	err := ErrConfigRequestFailed{URL: "https://example.com/config", Cause: cause}
	assert.Contains(t, err.Error(), "https://example.com/config")
	assert.ErrorIs(t, err, cause)
}

func TestErrUnexpectedStatus(t *testing.T) {
	err := ErrUnexpectedStatus{StatusCode: 503, Body: "service unavailable"}
	assert.Contains(t, err.Error(), "503")
	assert.Contains(t, err.Error(), "service unavailable")
}

func TestErrConfigWriteFailed(t *testing.T) {
	cause := assert.AnError
	err := ErrConfigWriteFailed{Path: "/tmp/bad.yaml", Cause: cause}
	assert.Contains(t, err.Error(), "/tmp/bad.yaml")
	assert.ErrorIs(t, err, cause)
}

func TestErrPollFailed(t *testing.T) {
	cause := assert.AnError
	err := ErrPollFailed{SessionID: "session-123", Cause: cause}
	assert.Contains(t, err.Error(), "session-123")
	assert.ErrorIs(t, err, cause)
}

func TestErrPollTimeout(t *testing.T) {
	err := ErrPollTimeout{SessionID: "session-abc", Timeout: 300}
	assert.Contains(t, err.Error(), "300")
	assert.Contains(t, err.Error(), "session-abc")
}

func TestErrResponseDecodeFailed(t *testing.T) {
	cause := assert.AnError
	err := ErrResponseDecodeFailed{Cause: cause}
	assert.Contains(t, err.Error(), "failed to decode")
	assert.ErrorIs(t, err, cause)
}

func TestErrInvalidTimeout(t *testing.T) {
	err := ErrInvalidTimeout{Value: -5}
	assert.Contains(t, err.Error(), "-5")
	assert.Contains(t, err.Error(), "must be > 0")
}

func TestRunInteractive_RejectsNonPositiveTimeout(t *testing.T) {
	for _, timeout := range []int{0, -5} {
		flags := validFlags964(t, "http://127.0.0.1:0")
		flags.timeout = timeout
		var typed ErrInvalidTimeout
		if err := runInteractive(flags); !errors.As(err, &typed) || typed.Value != timeout {
			t.Errorf("timeout %d: expected ErrInvalidTimeout, got %T: %v", timeout, err, err)
		}
	}
}
