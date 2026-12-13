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
	restiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/iam"
)

// NewIAMRESTAdapter wraps the IAM service's SDK client for the REST IAM
// router and states the configured backend: the pinned embedded transport
// or a remote IAM service. The capabilities report advertises a
// backend-dependent operation from the embedded transport's method table,
// or, for a remote IAM service, only from the client's method inventory
// (MethodSupport): a remote service whose inventory is unknown is not
// assumed to serve any of them.
func NewIAMRESTAdapter(svc *IAMService) *restiam.QuicBaaSIAMAdapter {
	return restiam.NewQuicBaaSIAMAdapter(svc.Client(), restiam.WithEmbeddedTransport(svc.EmbeddedBackend()))
}
