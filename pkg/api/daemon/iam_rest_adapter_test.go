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

// TestNewIAMRESTAdapterRemoteBackend: a remote IAM service serves the
// backend-dependent operations, so the adapter the daemon and serve build
// advertises them; an embedded backend is advertised from the pinned
// embedded transport's method table.
func TestNewIAMRESTAdapterRemoteBackend(t *testing.T) {
	ctx := context.Background()
	ops := []string{
		restiam.OpValidatePolicy, restiam.OpUpdatePolicy, restiam.OpUpdateApp,
		restiam.OpRotateAppSecret, restiam.OpTestPolicy,
	}

	remote := NewIAMRESTAdapter(&IAMService{iamClient: remoteIAMClient{}, embedded: false})
	for _, op := range ops {
		assert.True(t, remote.SupportsOperation(ctx, op), "remote backend serves %s", op)
	}

	embedded := NewIAMRESTAdapter(&IAMService{iamClient: remoteIAMClient{}, embedded: true})
	for _, op := range ops {
		assert.False(t, embedded.SupportsOperation(ctx, op), "the pinned embedded transport does not dispatch %s", op)
	}
}
