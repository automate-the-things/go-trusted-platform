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

//go:build iam && codec_msgpack && codec_cbor && codec_json

package daemon

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestErrorTypes_TPM2ServiceErrors(t *testing.T) {
	t.Run("ErrInvalidCertificatePEM", func(t *testing.T) {
		err := ErrInvalidCertificatePEM{}
		assert.Equal(t, "invalid PEM-encoded certificate", err.Error())
	})

	t.Run("ErrTPM2ServiceNotAvailable", func(t *testing.T) {
		err := ErrTPM2ServiceNotAvailable{}
		assert.Equal(t, "TPM2 service not available", err.Error())
	})

	t.Run("ErrIDevIDNotFound", func(t *testing.T) {
		err := ErrIDevIDNotFound{}
		assert.Equal(t, "IDevID not found in TPM", err.Error())
	})

	t.Run("ErrIAKNotFound", func(t *testing.T) {
		err := ErrIAKNotFound{}
		assert.Equal(t, "IAK not found in TPM", err.Error())
	})

	t.Run("ErrIDevIDCertificateNotFound", func(t *testing.T) {
		err := ErrIDevIDCertificateNotFound{}
		assert.Equal(t, "IDevID certificate not installed", err.Error())
	})

	t.Run("ErrIAKCertificateNotFound", func(t *testing.T) {
		err := ErrIAKCertificateNotFound{}
		assert.Equal(t, "IAK certificate not installed", err.Error())
	})

	t.Run("ErrTPM2OperationFailed", func(t *testing.T) {
		cause := assert.AnError
		err := ErrTPM2OperationFailed{Operation: "CreateIDevID", Cause: cause}
		assert.Contains(t, err.Error(), "TPM2 operation CreateIDevID failed")
		assert.Equal(t, cause, err.Unwrap())
	})
}

func TestErrorTypes_ContainerServiceErrors(t *testing.T) {
	t.Run("ErrContainerServiceNotAvailable", func(t *testing.T) {
		err := ErrContainerServiceNotAvailable{}
		assert.Equal(t, "container service not available", err.Error())
	})

	t.Run("ErrContainerNotFound", func(t *testing.T) {
		err := ErrContainerNotFound{ContainerID: "container-123"}
		assert.Equal(t, "container not found: container-123", err.Error())
	})

	t.Run("ErrContainerOperationFailed", func(t *testing.T) {
		cause := assert.AnError
		err := ErrContainerOperationFailed{Operation: "Start", Cause: cause}
		assert.Contains(t, err.Error(), "container operation Start failed")
		assert.Equal(t, cause, err.Unwrap())
	})
}
