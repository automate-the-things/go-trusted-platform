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

//go:build kubernetes

package csi

import (
	"errors"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Errors of New: the configuration is not one a driver can be served from.
var (
	// ErrInvalidDriverName is a driver name that is missing or is not in the
	// form CSI requires. There is no default name.
	ErrInvalidDriverName = errors.New("csi: the driver name must be a domain name of at most 63 characters")
	// ErrVersionRequired is a missing driver version.
	ErrVersionRequired = errors.New("csi: the driver version is required")
	// ErrInvalidEndpoint is an endpoint that names no Unix socket.
	ErrInvalidEndpoint = errors.New("csi: the endpoint must be unix:///<absolute path>.sock")
)

// ErrEndpointInUse is an endpoint path that Serve does not take over: another
// server answers on it, or it is a file that is not a socket.
var ErrEndpointInUse = errors.New("csi: the endpoint is in use")

// Refusals of a volume request. Each reaches the caller as its gRPC code,
// also when it is wrapped.
var (
	// ErrAccessModeNotSupported is an access mode other than those of a
	// single node, or none.
	ErrAccessModeNotSupported error = &refusal{codes.InvalidArgument, "csi: a volume is used by one node at a time"}
	// ErrBlockModeNotSupported is a volume asked for as a raw block device, or
	// without an access type.
	ErrBlockModeNotSupported error = &refusal{codes.InvalidArgument, "csi: a volume is provided as a mounted file system only"}
	// ErrSourceNotSupported is a volume asked for with content to start from.
	ErrSourceNotSupported error = &refusal{codes.InvalidArgument, "csi: a volume is not made from a snapshot or another volume"}
)

// refusal is an error with the gRPC code it is reported as.
type refusal struct {
	code    codes.Code
	message string
}

func (r *refusal) Error() string { return r.message }

// GRPCStatus is what the gRPC server and status.FromError read the code from.
func (r *refusal) GRPCStatus() *status.Status { return status.New(r.code, r.message) }
