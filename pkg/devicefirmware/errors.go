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

package devicefirmware

import "fmt"

// ErrCanceled indicates a read that its caller stopped, which says nothing
// about the devices.
type ErrCanceled struct {
	Cause error
}

func (e ErrCanceled) Error() string {
	return fmt.Sprintf("devicefirmware: reading the firmware revisions was stopped: %v", e.Cause)
}

func (e ErrCanceled) Unwrap() error {
	return e.Cause
}

// ErrNoFirmwareReader indicates a controller client that reads no firmware
// revisions, such as one over IPMI.
type ErrNoFirmwareReader struct{}

func (ErrNoFirmwareReader) Error() string {
	return "devicefirmware: the protocol of the management controller reads no firmware revisions"
}
