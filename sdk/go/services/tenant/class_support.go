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

package tenant

import (
	"context"
	"fmt"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// invalidIsolationClass starts the message of every refusal of a class that
// names none, on every transport.
const invalidIsolationClass = "invalid tenant isolation class"

// noSuchIsolationClass is a number that names no class in any version.
const noSuchIsolationClass platformv1.TenantIsolationClass = -1

// requireIsolationClassSupport returns an error unless the server reads the
// isolation class of a creation. It asks for a creation no server can do, with
// no name and with a class that names none. A server that reads the class
// refuses the class; an older one ignores it and refuses the missing name.
func (c *Client) requireIsolationClassSupport(ctx context.Context) error {
	_, err := c.grpc.CreateTenant(ctx, &platformv1.CreateTenantRequest{IsolationClass: noSuchIsolationClass})
	if err != nil && strings.Contains(status.Convert(err).Message(), invalidIsolationClass) {
		return nil
	}
	if code := status.Code(err); code != codes.OK && code != codes.InvalidArgument {
		return fmt.Errorf("ask the server whether it supports tenant isolation classes: %w", err)
	}
	return status.Error(codes.FailedPrecondition,
		"the server does not support tenant isolation classes, so the tenant was not created")
}
