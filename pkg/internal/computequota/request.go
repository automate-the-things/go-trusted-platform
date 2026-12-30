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

package computequota

import (
	"context"

	"google.golang.org/grpc/metadata"
)

type callerKey struct{}

// caller is who a create is for: a tenant, or the platform's local operator.
type caller struct {
	tenantID string
	operator bool
}

// WithCaller returns a context whose creates take from the quota of the tenant
// the caller is authenticated for. The tenant is never one a request names. A
// create for an empty tenant is refused.
func WithCaller(ctx context.Context, tenantID string) context.Context {
	return context.WithValue(ctx, callerKey{}, caller{tenantID: tenantID})
}

// WithOperator returns a context whose creates take from the platform's quota.
// It is for a caller positively identified as the platform's local operator.
func WithOperator(ctx context.Context) context.Context {
	return context.WithValue(ctx, callerKey{}, caller{operator: true})
}

// CallerTenant returns the function that names the tenant a create takes from:
// the tenant of WithCaller, or platformTenant for WithOperator. A context with
// neither is refused with ErrNoTenant.
func CallerTenant(platformTenant string) func(ctx context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		who, _ := ctx.Value(callerKey{}).(caller)
		if who.operator {
			who.tenantID = platformTenant
		}
		if who.tenantID == "" {
			return "", ErrNoTenant{}
		}
		return who.tenantID, nil
	}
}

type limitsKey struct{}

// ContainerLimits are the resource limits a request sets on a container, in the
// form the container runtime takes them. An empty field was not set.
type ContainerLimits struct {
	CPUs   string // a number of CPUs, "1.5"
	Memory string // "512M"
	Pids   int64
}

// WithContainerLimits returns a context whose container creates run with, and
// reserve, the limits.
func WithContainerLimits(ctx context.Context, limits ContainerLimits) context.Context {
	return context.WithValue(ctx, limitsKey{}, limits)
}

// ContainerLimitsOf returns the limits of WithContainerLimits.
func ContainerLimitsOf(ctx context.Context) ContainerLimits {
	limits, _ := ctx.Value(limitsKey{}).(ContainerLimits)
	return limits
}

// RefKey is the metadata key a migrating VM's configuration carries its
// allocation's reference under.
const RefKey = "trusted-platform.quota-allocation"

// refHeader carries the reference between the two daemons of a migration.
const refHeader = "x-quota-allocation"

// SendRef returns a context whose gRPC call hands ref to the other daemon. The
// allocation ID in it is random, so only who holds the VM can name it.
func SendRef(ctx context.Context, ref string) context.Context {
	if ref == "" {
		return ctx
	}
	return metadata.AppendToOutgoingContext(ctx, refHeader, ref)
}

// ReceivedRef is the reference of SendRef at the receiving daemon, or empty.
func ReceivedRef(ctx context.Context) string {
	values := metadata.ValueFromIncomingContext(ctx, refHeader)
	if len(values) != 1 {
		return ""
	}
	return values[0]
}
