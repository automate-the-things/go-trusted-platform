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
	"testing"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-trusted-platform/internal/iamtransport"
)

// remoteIAMClient stands for the SDK client of a remote IAM service.
type remoteIAMClient struct {
	quicbaassdk.IAMClient
}

// TestNewIAMRESTAdapterStatesBackend: the adapter the daemon and serve
// build is handed the IAM service's client with its configured backend
// stated (embedded or remote); how the adapter advertises each backend's
// operations is covered in the rest/iam package.
func TestNewIAMRESTAdapterStatesBackend(t *testing.T) {
	client := remoteIAMClient{}
	assert.Equal(t, iamtransport.Client{IAMClient: client, Embedded: false},
		iamRESTClient(&IAMService{iamClient: client, embedded: false}))
	assert.Equal(t, iamtransport.Client{IAMClient: client, Embedded: true},
		iamRESTClient(&IAMService{iamClient: client, embedded: true}))
	assert.Nil(t, iamRESTClient(&IAMService{}), "no IAM client stays nil")
	assert.NotNil(t, NewIAMRESTAdapter(&IAMService{iamClient: client}))
}
