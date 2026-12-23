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

package commands

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/platform/service"
	gwstate "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/state"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	v1 "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	sdkmetering "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/metering"
)

// trafficTenantClient knows tenant-a and tenant-b.
type trafficTenantClient struct{ stubTenantClient }

func (trafficTenantClient) Get(_ context.Context, id string) (*iam.Tenant, error) {
	if id != "tenant-a" && id != "tenant-b" {
		return nil, errors.New("no such tenant")
	}
	return &iam.Tenant{ID: id, Name: id}, nil
}

// newTrafficControlPlane is a control plane with its traffic sink set up as
// serve sets it up, and what the sink logs.
func newTrafficControlPlane(t *testing.T) (*gatewayControlPlane, *bytes.Buffer) {
	t.Helper()
	tenants, err := newIAMOnlyTenantManager(trafficTenantClient{}, stubRoleClient{})
	require.NoError(t, err)
	gw := newGatewayControlPlaneForTest(t, "gateway: {}\n")
	logger, logged := bufferLogger()
	initGatewayTraffic(logger, &app.App{PlatformDir: t.TempDir()}, gw, tenants)
	require.NotNil(t, gw.Traffic)
	return gw, logged
}

func gatewayTraffic(tenantID, point string, in, out uint64) sdkmetering.TrafficCounters {
	return sdkmetering.TrafficCounters{
		TenantID: tenantID,
		Point:    sdkmetering.Point{Kind: sdkmetering.PointGateway, ID: point},
		BytesIn:  in, BytesOut: out, ConnectionsOpened: 1,
	}
}

func postTraffic(t *testing.T, router http.Handler, counters ...sdkmetering.TrafficCounters) {
	t.Helper()
	body, err := json.Marshal(&gwstate.Snapshot{
		GatewayID: "edge-01",
		Traffic:   &gwstate.TrafficReport{StartID: "run-1", Counters: counters},
	})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/telemetry", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, asGateway(req, "edge-01"))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

func trafficTotals(t *testing.T, gw *gatewayControlPlane) []sdkmetering.TrafficCounters {
	t.Helper()
	got, err := gw.Traffic.store.Totals("edge-01")
	require.NoError(t, err)
	return got
}

// daemonTrafficRouter is the daemon REST server's router, wired to gw.
func daemonTrafficRouter(t *testing.T, gw *gatewayControlPlane) http.Handler {
	t.Helper()
	rest := newDaemonRESTServer(t)
	logger, _ := bufferLogger()
	wireGatewayControlPlane(logger, restOnlyDaemon{rest: rest}, gw)
	return rest.Router()
}

func TestTraffic_UnknownTenantRefused(t *testing.T) {
	gw, logged := newTrafficControlPlane(t)
	router := daemonTrafficRouter(t, gw)
	unitPort := gatewayTraffic("tenant-a", "web", 9, 9)
	unitPort.Point.Kind = sdkmetering.PointUnitPort

	postTraffic(t, router,
		gatewayTraffic("tenant-x", "edge-a", 1, 1), gatewayTraffic("tenant-x", "edge-b", 1, 1),
		gatewayTraffic("", "edge-a", 1, 1), gatewayTraffic("tenant-b", " ", 1, 1), unitPort,
		gatewayTraffic("tenant-a", "edge-a", 10, 20))

	assert.Equal(t, []sdkmetering.TrafficCounters{gatewayTraffic("tenant-a", "edge-a", 10, 20)}, trafficTotals(t, gw))
	assert.Equal(t, 1, strings.Count(logged.String(), "gateway traffic entries dropped"), logged.String())
	assert.Contains(t, logged.String(), "tenant-x")
}

func TestTraffic_OversizedReportDropped(t *testing.T) {
	gw, logged := newTrafficControlPlane(t)
	counters := make([]sdkmetering.TrafficCounters, 0, maxTrafficEntries+1)
	for i := range maxTrafficEntries + 1 {
		counters = append(counters, gatewayTraffic("tenant-a", fmt.Sprintf("edge-%04d", i), 1, 1))
	}
	router := daemonTrafficRouter(t, gw)

	postTraffic(t, router, counters...)
	assert.Empty(t, trafficTotals(t, gw))
	assert.Contains(t, logged.String(), "too many entries")

	postTraffic(t, router, counters[:maxTrafficEntries]...)
	assert.Len(t, trafficTotals(t, gw), maxTrafficEntries)
}

// TestTraffic_StoreErrorKeepsTelemetry: a total that cannot be kept is
// logged, and the snapshot it came with is stored.
func TestTraffic_StoreErrorKeepsTelemetry(t *testing.T) {
	gw, logged := newTrafficControlPlane(t)
	router := daemonTrafficRouter(t, gw)
	require.NoError(t, gw.Traffic.store.Add("edge-01", &gwstate.TrafficReport{
		StartID:  "run-0",
		Counters: []sdkmetering.TrafficCounters{gatewayTraffic("tenant-a", "edge-a", math.MaxUint64, 0)},
	}))

	postTraffic(t, router, gatewayTraffic("tenant-a", "edge-a", 1, 1))
	assert.Contains(t, logged.String(), "not fully counted")
	_, err := gw.Store.Get("edge-01")
	assert.NoError(t, err)
}

func TestTraffic_NoTenantManagerNoSink(t *testing.T) {
	gw := newGatewayControlPlaneForTest(t, "gateway: {}\n")
	logger, logged := bufferLogger()
	initGatewayTraffic(logger, &app.App{PlatformDir: t.TempDir()}, gw, nil)
	assert.Nil(t, gw.Traffic)
	assert.Equal(t, 1, strings.Count(logged.String(), "\n"), logged.String())

	postTraffic(t, daemonTrafficRouter(t, gw), gatewayTraffic("tenant-a", "edge-a", 1, 1))
	snap, err := gw.Store.Get("edge-01")
	require.NoError(t, err)
	assert.Nil(t, snap.Traffic)
}

// ecdsaKeys signs the webservice's tokens with one key.
type ecdsaKeys struct{ key *ecdsa.PrivateKey }

func (k ecdsaKeys) Signer(context.Context, *xkmssdk.KeyAttributes) (crypto.Signer, error) {
	return k.key, nil
}

// bundleCA is a CA that only hands out its bundle.
type bundleCA struct {
	trustedca.CACertificateAuthority
	bundle []byte
}

func (c bundleCA) CABundle() ([]byte, error) { return c.bundle, nil }

// webserviceTrafficRouter is the webservice's v1 router over a registry
// that carries gw as serve passes it.
func webserviceTrafficRouter(t *testing.T, gw *gatewayControlPlane) http.Handler {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	logger, _ := bufferLogger()
	writer := response.NewResponseWriter(logger, nil)
	registry := v1.NewHandlerRegistry(context.Background(), v1.RegistryParams{
		Logger:          logger,
		HTTPWriter:      writer,
		XKMS:            ecdsaKeys{key},
		ServiceRegistry: &service.Registry{},
		ServerKeyAttributes: &xkmssdk.KeyAttributes{
			CN: "web", KeyAlgorithm: x509.ECDSA, Hash: crypto.SHA256, SignatureAlgorithm: x509.ECDSAWithSHA256,
		},
		CA:                bundleCA{bundle: testutil.GenerateTestTLSBundle(t).CACertPEM},
		WebServiceConfig:  &v1.Config{},
		GatewayStateStore: gw.Store,
		GatewayTraffic:    gw.Traffic,
	})
	root := mux.NewRouter()
	v1.NewRouter(logger, nil, nil, nil, registry, writer).
		RegisterRoutes(root.PathPrefix("/api/v1").Subrouter())
	return root
}

// TestTraffic_WiredInBothRouters: the daemon REST server and the webservice
// router count into the same totals.
func TestTraffic_WiredInBothRouters(t *testing.T) {
	gw, _ := newTrafficControlPlane(t)

	postTraffic(t, daemonTrafficRouter(t, gw), gatewayTraffic("tenant-a", "edge-a", 10, 20))
	require.Equal(t, []sdkmetering.TrafficCounters{gatewayTraffic("tenant-a", "edge-a", 10, 20)}, trafficTotals(t, gw))

	postTraffic(t, webserviceTrafficRouter(t, gw), gatewayTraffic("tenant-a", "edge-a", 15, 40))
	assert.Equal(t, []sdkmetering.TrafficCounters{gatewayTraffic("tenant-a", "edge-a", 15, 40)}, trafficTotals(t, gw))
}
