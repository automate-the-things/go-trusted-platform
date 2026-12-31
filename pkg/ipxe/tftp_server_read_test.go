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

package ipxe

import (
	"errors"
	"io"
	"net"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
)

// The tests of this file check the TFTP read handler with a missing file and with
// a transfer that fails.

// TestTFTPServer_readHandler_FileNotFound tests TFTP read handler with missing file.
func TestTFTPServer_readHandler_FileNotFound(t *testing.T) {
	logger := logging.DefaultLogger()
	config := DefaultServerConfig()
	server := NewTFTPServer(config, net.ParseIP("192.0.2.1"), logger)

	// Don't add any firmware

	mockReader := &errorMockReaderFrom{}

	err := server.readHandler("nonexistent.efi", mockReader)
	assert.Error(t, err)
	// Use errors.Is because the error wraps the sentinel via SentinelCauseError.
	assert.True(t, errors.Is(err, ErrFirmwareNotFound), "error should wrap ErrFirmwareNotFound")
}

// TestTFTPServer_readHandler_TransferError tests error handling during
// TFTP transfer.
func TestTFTPServer_readHandler_TransferError(t *testing.T) {
	logger := logging.DefaultLogger()
	config := DefaultServerConfig()
	server := NewTFTPServer(config, net.ParseIP("192.0.2.1"), logger)

	// Setup firmware
	testData := []byte("test firmware")
	server.firmwareMu.Lock()
	server.firmware["test.efi"] = testData
	server.firmwareMu.Unlock()

	// Create a mock that returns error on ReadFrom
	mockReader := &errorMockReaderFrom{
		err: io.ErrClosedPipe,
	}

	err := server.readHandler("test.efi", mockReader)
	assert.Error(t, err)
	assert.Equal(t, io.ErrClosedPipe, err)
}

// errorMockReaderFrom is a mock that returns an error on ReadFrom.
type errorMockReaderFrom struct {
	err error
}

func (m *errorMockReaderFrom) ReadFrom(r io.Reader) (int64, error) {
	return 0, m.err
}

func (m *errorMockReaderFrom) RemoteAddr() net.UDPAddr {
	return net.UDPAddr{IP: net.ParseIP("192.0.2.100"), Port: 12345}
}

func (m *errorMockReaderFrom) SetSize(size int64) {}
