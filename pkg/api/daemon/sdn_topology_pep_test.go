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

//go:build codec_msgpack

package daemon

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	quiciam "github.com/jeremyhahn/go-quicbaas/pkg/iam"
	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/auth/iamuser/iamusertest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestGetNetworkTopology_CertificateOverTheEmbeddedTransport: the embedded
// transport's SDK PEP answers no Check, so the decision point
// certificatePrincipalPEP picks decides whether a system tenant certificate
// gets the whole network: the app's policy engine when there is one, else
// nobody is admitted.
func TestGetNetworkTopology_CertificateOverTheEmbeddedTransport(t *testing.T) {
	embedded := iamusertest.NewEmbedded(t)
	userID := embedded.AddUser(t, sysTenant, "operator@example.com", "operator", quiciam.LifecycleActive)
	engineGranting := func(permission string) stubIAMProviderService {
		return stubIAMProviderService{engine: quiciam.NewPolicyEngine(quiciam.PolicyEngineOptions{
			RBACAuthorizer: stubRBACAuthorizer{allowed: map[string]bool{
				userID + "|" + sysTenant + "|" + permission: true,
			}},
		})}
	}

	for name, tc := range map[string]struct {
		app  any
		want codes.Code
	}{
		"the engine grants sdn:read": {app: engineGranting("sdn:read"), want: codes.OK},
		"the engine grants another":  {app: engineGranting("sdn:write"), want: codes.PermissionDenied},
		"no engine":                  {app: stubPlainService{}, want: codes.PermissionDenied},
	} {
		t.Run(name, func(t *testing.T) {
			pep, _ := certificatePrincipalPEP(context.Background(), tc.app, embedded.Client.PEP())
			svc := newTopologyTestService()
			src := svc.topologySource
			src.peers = &iamTokenAuthorizer{pep: pep, iam: embedded.Client}
			svc.setTopologySource(src)

			_, err := svc.GetNetworkTopology(topologyCallerCtx(sysTenant), &platformv1.GetNetworkTopologyRequest{})
			assert.Equal(t, tc.want, status.Code(err))
		})
	}
}

// TestNew_TheTopologyAsksTheCertificateDecisionPoint builds the daemon with
// New over the embedded service. The SDK PEP of that service answers every
// Check with an error, so the topology's peers decide only when New gives them
// the decision point of certificate callers. The allow is shown with
// audit:read: the pinned IAM stores no role with sdn:read, which its
// vocabulary does not declare.
func TestNew_TheTopologyAsksTheCertificateDecisionPoint(t *testing.T) {
	ctx := context.Background()
	a := &app.App{
		Logger:         logging.DefaultLogger(),
		Hostname:       "harness",
		Domain:         "example.internal",
		PlatformDir:    t.TempDir(),
		QuicBaaSConfig: quicbaas.MemoryTestConfig(t),
	}
	t.Cleanup(func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		assert.NoError(t, a.Close(closeCtx))
	})
	// Starts the embedded service, which New's IAM service needs.
	_, err := a.ServiceRegistry()
	require.NoError(t, err)

	config := testConfig(filepath.Join(t.TempDir(), "daemon.sock"))
	config.App = a
	config.SkipIAMValidation = false
	config.EnableREST = false
	d, err := New(config)
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := d.Stop(context.Background()); err != nil {
			assert.ErrorIs(t, err, ErrDaemonNotRunning{})
		}
	})

	iam := d.iamService.Client()
	_, err = iam.Role().Create(ctx, sysTenant, &sdkiam.CreateRoleRequest{ID: "log-reader", Name: "log-reader", Permissions: []string{"audit:read"}})
	require.NoError(t, err)
	user, err := iam.User().Create(ctx, sysTenant, &sdkiam.CreateUserRequest{
		Username: "operator", Email: "operator@example.internal", Lifecycle: "active", Roles: []string{"log-reader"},
	})
	require.NoError(t, err)

	peers := d.sdnService.topologySource.peers
	require.NotNil(t, peers)
	caller := &platformtoken.AuthorizedContext{Subject: user.ID, TenantID: sysTenant}
	allowed, err := peers.CheckPeerPermission(ctx, caller, "audit", "read")
	require.NoError(t, err, "the topology asks a decision point that answers")
	assert.True(t, allowed, "the user's role has audit:read")
	allowed, err = peers.CheckPeerPermission(ctx, caller, "sdn", "read")
	require.NoError(t, err)
	assert.False(t, allowed, "the user's role has no sdn:read")

	assert.ErrorIs(t, d.sdnService.topologySource.authorizeWhole(topologyCallerCtx(sysTenant), sysTenant), errWholeTopologyDenied)
}
