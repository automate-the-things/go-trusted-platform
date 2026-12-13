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
	"testing"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/stretchr/testify/assert"

	restiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/iam"
)

// remoteIAMClient stands for the SDK client of a remote IAM service: a
// client whose transport the adapter cannot read and which has no typed
// capability call.
type remoteIAMClient struct {
	quicbaassdk.IAMClient
}

// inventoryIAMClient is a remote IAM client with a method inventory: it
// serves the methods named in serves.
type inventoryIAMClient struct {
	quicbaassdk.IAMClient
	serves map[string]bool
}

func (c inventoryIAMClient) SupportsMethod(_ context.Context, _, method string) (bool, error) {
	return c.serves[method], nil
}

// TestNewIAMRESTAdapterRemoteBackend: a remote IAM service whose client
// has no method inventory (MethodSupport) is not assumed to serve the
// backend-dependent operations, so the adapter the daemon and serve build
// leaves them disabled; an embedded backend is advertised from the pinned
// embedded transport's method table.
func TestNewIAMRESTAdapterRemoteBackend(t *testing.T) {
	ctx := context.Background()
	ops := []string{
		restiam.OpValidatePolicy, restiam.OpUpdatePolicy, restiam.OpUpdateApp,
		restiam.OpRotateAppSecret, restiam.OpTestPolicy,
	}

	remote := NewIAMRESTAdapter(&IAMService{iamClient: remoteIAMClient{}, embedded: false})
	for _, op := range ops {
		assert.False(t, remote.SupportsOperation(ctx, op), "a remote backend without a method inventory is not assumed to serve %s", op)
	}

	inventoried := NewIAMRESTAdapter(&IAMService{iamClient: inventoryIAMClient{serves: map[string]bool{"Update": true}}, embedded: false})
	assert.True(t, inventoried.SupportsOperation(ctx, restiam.OpUpdatePolicy), "the remote inventory lists Policy.Update")
	assert.False(t, inventoried.SupportsOperation(ctx, restiam.OpValidatePolicy), "the remote inventory lacks Policy.Validate")

	embedded := NewIAMRESTAdapter(&IAMService{iamClient: remoteIAMClient{}, embedded: true})
	for _, op := range ops {
		assert.False(t, embedded.SupportsOperation(ctx, op), "the pinned embedded transport does not dispatch %s", op)
	}
}
