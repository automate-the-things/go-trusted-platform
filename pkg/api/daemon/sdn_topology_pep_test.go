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
	"testing"

	quiciam "github.com/jeremyhahn/go-quicbaas/pkg/iam"
	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/auth/iamuser/iamusertest"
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
