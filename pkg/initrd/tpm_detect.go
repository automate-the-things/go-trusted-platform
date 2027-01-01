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

package initrd

import (
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tpmdetect"
)

// TPMType is the shared TPM type.
type TPMType = tpmdetect.TPMType

const (
	// HardwareTPM represents a physical TPM device
	HardwareTPM = tpmdetect.HardwareTPM

	// SoftwareTPM represents a software TPM (swtpm)
	SoftwareTPM = tpmdetect.SoftwareTPM
)

// TPMDetector is the shared TPM detector.
type TPMDetector = tpmdetect.TPMDetector

// NewTPMDetector creates a TPM detector for the host the initrd runs on.
func NewTPMDetector(logger *logging.Logger) *TPMDetector {
	return tpmdetect.New(logger, tpmdetect.Host{})
}
