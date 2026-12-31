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

package provision

// provisionFlags holds the common flags for provisioning commands.
type provisionFlags struct {
	serverURL string
	ekSerial  string
	mac       string
	eabKID    string
	eabHMAC   string
	output    string
	timeout   int

	// ekCert is the path of the device's TPM EK certificate, or empty.
	ekCert string
}

// The statuses of a delivered configuration and of a session that waits for
// an operator.
const (
	statusOK      = "ok"
	statusPending = "pending"
)
