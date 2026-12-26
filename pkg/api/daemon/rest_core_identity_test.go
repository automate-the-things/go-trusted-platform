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

//go:build iam

package daemon

import (
	"context"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
)

// TestNew_MountsIdentityKMSAndOverlayGroups builds a daemon on an App with an
// embedded in-memory QuicBaaS service and an overlay, and checks the sources
// TestNew_MountsRESTCoreGroups cannot set: KMS, Overlay and IAM each mount a
// route that is gone when New passes the source as nil, a nil IAMPEP makes
// New fail, and the mounted verify route answers from IAMTokens, the instance
// the other transports use.
func TestNew_MountsIdentityKMSAndOverlayGroups(t *testing.T) {
	a := &app.App{
		Logger:         logging.DefaultLogger(),
		Hostname:       "harness",
		Domain:         "example.internal",
		PlatformDir:    t.TempDir(),
		QuicBaaSConfig: quicbaas.MemoryTestConfig(t),
		SDNConfig: &sdn.Config{Overlay: &sdn.OverlayConfig{
			Enabled:           true,
			VTEPAddress:       "127.0.0.1",
			UnderlayInterface: "lo",
		}},
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		assert.NoError(t, a.Close(ctx))
	})
	// Starts the embedded service, which New's IAM and KMS services need.
	_, err := a.ServiceRegistry()
	require.NoError(t, err)

	config := testConfig(filepath.Join(t.TempDir(), "daemon.sock"))
	config.App = a
	config.EnableREST = true
	config.SkipIAMValidation = false
	config.EnableMTLS = true
	config.MTLSClientCAPool = newGatePKI(t).pool
	config.PlatformTenantID = iamRESTSystemTenant
	key := newPTIssuerKey(t)
	config.PlatformToken = PlatformTokenConfig{
		Enabled:     true,
		Issuer:      testPTIssuer,
		JWKSURL:     key.jwksHandler(t).URL,
		Audience:    testPTAudience,
		AllowBearer: true,
		AuthzMode:   "offline",
	}
	d, err := New(config)
	require.NoError(t, err, "New fails here when it passes IAM without IAMPEP")
	t.Cleanup(func() {
		// Stop does nothing on a daemon that was never started, so the
		// overlay controller New started is stopped here.
		if c, ok := d.overlayCtrl.(interface{ Stop(context.Context) error }); ok {
			assert.NoError(t, c.Stop(context.Background()))
		}
		if err := d.Stop(context.Background()); err != nil {
			assert.ErrorIs(t, err, ErrDaemonNotRunning{})
		}
	})
	require.NotNil(t, d.concreteRestServer)

	served := testutil.WalkServingRoutes(t, d.concreteRestServer.Router())
	for source, route := range map[string]string{
		"KMS":     "GET /api/v1/kms/status",
		"Overlay": "GET /api/v1/sdn/overlay/status",
		"IAM":     "GET /api/v1/iam/tenants",
	} {
		assert.Contains(t, served, route, "New does not mount the %s group", source)
	}

	require.NotNil(t, d.iamTokenService)
	assert.Same(t, d.iamTokenService, d.concreteRestServer.iamTokens,
		"REST must verify tokens with the service the other transports use")
	assert.IsType(t, authFactorRoleDirectory{}, d.concreteRestServer.authFactorDirectory,
		"auth-factor issuance must read the IAM directory with the embedded role lookup")

	// SetIAMHandlers reads the token service once, so the pointer above does
	// not show that the mounted route has a verifier: ask the route.
	caller := key.sign(t, "reader", iamRESTTenantA, []string{"iam:read"})
	subject := key.sign(t, "svc-a", iamRESTTenantA, []string{"dns:read"})
	recorder := postVerify(d.concreteRestServer, caller, `{"token":"`+subject+`"}`)
	require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
	got := decodeVerify(t, recorder)
	assert.True(t, got.Valid, "the shared verifier must accept a token its issuer signed: %s", got.Reason)
	assert.Equal(t, "svc-a", got.Subject)
	assert.Equal(t, iamRESTTenantA, got.TenantID)
}
