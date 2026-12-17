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
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// TestDaemonMCPGetServiceRefusesUnknownName proves platform_daemon_get_service
// refuses a name the daemon does not know with NotFound naming it, as REST
// refuses GET /api/v1/services/{service} (#3381).
func TestDaemonMCPGetServiceRefusesUnknownName(t *testing.T) {
	_, provider := newDaemonParityFixture(t)
	_, err := provider.DaemonGetService(context.Background(), "no-such-service")
	if got := status.Code(err); got != codes.NotFound {
		t.Fatalf("code = %v, want NotFound (err: %v)", got, err)
	}
	if !strings.Contains(err.Error(), "no-such-service") {
		t.Fatalf("error %q does not name the service", err)
	}
}

// TestDaemonQUICGetService covers OpDaemonGetService for a registered name,
// a known but unregistered one and an unknown one: the record comes back,
// and both refusals are NotFound naming the service, never Internal (#3381).
func TestDaemonQUICGetService(t *testing.T) {
	svc, _ := newDaemonParityFixture(t)
	h := &QUICServiceHandler{logger: logging.DefaultLogger(), daemonService: svc}
	get := func(name string) *quicwire.Response {
		t.Helper()
		payload, err := quicwire.EncodePayload(QUICDaemonServiceRequest{Name: name})
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		return h.handleDaemonGetService(context.Background(), &quicwire.Request{Payload: payload})
	}

	resp := get("tpm")
	if resp.Status != quicwire.StatusOK {
		t.Fatalf("tpm: status 0x%02X (%s), want OK", resp.Status, resp.Payload)
	}
	var info QUICDaemonServiceInfo
	if err := quicwire.DecodePayload(resp.Payload, &info); err != nil {
		t.Fatalf("decode tpm record: %v", err)
	}
	if info.Name != "tpm" {
		t.Fatalf("record name = %q, want tpm", info.Name)
	}

	for _, name := range []string{"dns", "no-such-service"} {
		resp := get(name)
		if resp.Status != quicwire.StatusNotFound {
			t.Errorf("%s: status 0x%02X (%s), want NotFound", name, resp.Status, resp.Payload)
		}
		if !strings.Contains(string(resp.Payload), name) {
			t.Errorf("%s: refusal %q does not name the service", name, resp.Payload)
		}
	}
}
