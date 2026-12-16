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
	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"

	"github.com/jeremyhahn/go-trusted-platform/internal/iamtransport"
	restiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/iam"
)

// NewIAMRESTAdapter wraps the IAM service's SDK client for the REST IAM
// router and states the configured backend: the pinned embedded transport
// or a remote IAM service. The capabilities report advertises a
// backend-dependent operation from the embedded transport's method table,
// and, for a remote IAM service, advertises all of them until the service
// refuses one with an unknown-method or Unimplemented answer: the pinned
// IAM SDK has no method discovery, so a control can be enabled at first
// and answer 501 once, after which it is reported disabled.
func NewIAMRESTAdapter(svc *IAMService) *restiam.QuicBaaSIAMAdapter {
	return restiam.NewQuicBaaSIAMAdapter(iamRESTClient(svc))
}

// iamRESTClient is the IAM service's SDK client with its backend stated
// for the REST IAM adapter.
func iamRESTClient(svc *IAMService) quicbaassdk.IAMClient {
	return iamtransport.State(svc.Client(), svc.EmbeddedBackend())
}
