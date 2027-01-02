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

package podman

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// The tests of this file check the text of container and image errors that carry
// no wrapped error, with and without an identifier.

// =============================================================================
// Container and image errors
// =============================================================================

func TestContainerError_WithIDNoErr(t *testing.T) {
	err := &ContainerError{
		ContainerID: "ctr-123",
		Operation:   "start",
		Err:         nil,
	}
	assert.Equal(t, "container ctr-123: start", err.Error())
}

func TestContainerError_NoIDNoErr(t *testing.T) {
	err := &ContainerError{
		ContainerID: "",
		Operation:   "create",
		Err:         nil,
	}
	assert.Equal(t, "create", err.Error())
}

func TestImageError_WithRefNoErr(t *testing.T) {
	err := &ImageError{
		ImageRef:  "alpine:latest",
		Operation: "pull",
		Err:       nil,
	}
	assert.Equal(t, "image alpine:latest: pull", err.Error())
}

func TestImageError_NoRefNoErr(t *testing.T) {
	err := &ImageError{
		ImageRef:  "",
		Operation: "list",
		Err:       nil,
	}
	assert.Equal(t, "list", err.Error())
}
