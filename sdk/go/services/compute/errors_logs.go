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

package compute

import (
	"errors"
	"fmt"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ErrVMIDRequired indicates that a virtual machine ID is required.
var ErrVMIDRequired = errors.New("VM ID is required")

// ErrReadVMLogsFailed is returned when reading a page of a virtual machine's
// log fails.
type ErrReadVMLogsFailed struct {
	ID    string
	Cause error
}

func (e *ErrReadVMLogsFailed) Error() string {
	return readLogsFailed("VM", e.ID, e.Cause)
}

func (e *ErrReadVMLogsFailed) Unwrap() error {
	return e.Cause
}

// ErrReadContainerLogsFailed is returned when reading a page of a container's
// log fails.
type ErrReadContainerLogsFailed struct {
	ID    string
	Cause error
}

func (e *ErrReadContainerLogsFailed) Error() string {
	return readLogsFailed("container", e.ID, e.Cause)
}

func (e *ErrReadContainerLogsFailed) Unwrap() error {
	return e.Cause
}

func readLogsFailed(workload, id string, cause error) string {
	if id != "" {
		return fmt.Sprintf("failed to read %s logs for %s: %v", workload, id, cause)
	}
	return fmt.Sprintf("failed to read %s logs: %v", workload, cause)
}

// ErrLogPositionGone is the cause of a failed page read whose cursor names a
// part of the log that is no longer kept.
type ErrLogPositionGone struct {
	// Oldest is the cursor of the oldest entry left; a read from it goes on.
	Oldest string
	Cause  error
}

func (e *ErrLogPositionGone) Error() string {
	return logPositionGoneText + e.Oldest
}

func (e *ErrLogPositionGone) Unwrap() error {
	return e.Cause
}

// logPositionGoneText is the server's answer to a position that is gone, up to
// the oldest position left.
const logPositionGoneText = "log position is gone: the oldest position left is "

// logPositionGone gives a refusal of a position that is gone its type and any
// other error back as it is. gRPC and QUIC carry the refusal as OutOfRange,
// REST as a 400, which arrives as InvalidArgument, and MCP, which has no code
// for it, as Internal; all of them keep the text.
func logPositionGone(err error) error {
	switch status.Code(err) {
	case codes.OutOfRange, codes.InvalidArgument, codes.Internal:
	default:
		return err
	}
	_, oldest, found := strings.Cut(status.Convert(err).Message(), logPositionGoneText)
	if !found || oldest == "" {
		return err
	}
	return &ErrLogPositionGone{Oldest: oldest, Cause: err}
}

// ErrContainerIDRequired indicates that a container ID is required.
var ErrContainerIDRequired = errors.New("container ID is required")

// ErrGetContainerLogsFailed is returned when getting container logs fails.
type ErrGetContainerLogsFailed struct {
	ID    string
	Cause error
}

func (e *ErrGetContainerLogsFailed) Error() string {
	if e.ID != "" {
		return fmt.Sprintf("failed to get container logs for %s: %v", e.ID, e.Cause)
	}
	return fmt.Sprintf("failed to get container logs: %v", e.Cause)
}

func (e *ErrGetContainerLogsFailed) Unwrap() error {
	return e.Cause
}
