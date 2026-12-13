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

// inventoryIAMClient is a remote IAM client with a SupportsMethod lookup of
// its own, which is no platform contract.
type inventoryIAMClient struct {
	quicbaassdk.IAMClient
	serves map[string]bool
}

func (c inventoryIAMClient) SupportsMethod(_ context.Context, _, method string) (bool, error) {
	return c.serves[method], nil
}

// TestNewIAMRESTAdapterRemoteBackend: the pinned IAM SDK has no method
// discovery, so the adapter the daemon and serve build offers a remote IAM
// service the backend-dependent operations until the service refuses one
// (a production backend can enable them), and never consults a lookup the
// client has of its own; an
// embedded backend is advertised from the pinned embedded transport's
// method table.
func TestNewIAMRESTAdapterRemoteBackend(t *testing.T) {
	ctx := context.Background()
	ops := []string{
		restiam.OpValidatePolicy, restiam.OpUpdatePolicy, restiam.OpUpdateApp,
		restiam.OpRotateAppSecret, restiam.OpTestPolicy,
	}

	remote := NewIAMRESTAdapter(&IAMService{iamClient: remoteIAMClient{}, embedded: false})
	for _, op := range ops {
		assert.True(t, remote.SupportsOperation(ctx, op), "a remote backend is offered %s until it refuses it", op)
	}

	inventoried := NewIAMRESTAdapter(&IAMService{iamClient: inventoryIAMClient{serves: map[string]bool{"Update": true}}, embedded: false})
	assert.True(t, inventoried.SupportsOperation(ctx, restiam.OpValidatePolicy), "a client's own lookup is not a platform inventory contract")

	embedded := NewIAMRESTAdapter(&IAMService{iamClient: remoteIAMClient{}, embedded: true})
	for _, op := range ops {
		assert.True(t, embedded.SupportsOperation(ctx, op), "the pinned go-quicbaas v0.16.2 embedded transport dispatches %s", op)
	}
}
