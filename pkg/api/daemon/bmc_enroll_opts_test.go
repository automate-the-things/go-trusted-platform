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

package daemon

import (
	"testing"

	bmcwebsvc "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/bmc"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// The REST enroll adapter hands the device the caller named to the App, so
// the enrollment is stamped on it and not on the path's BMC profile ID.
func TestRestEnrollOptsToApp_DeviceID(t *testing.T) {
	tval := true
	got := restEnrollOptsToApp(&bmcwebsvc.EnrollOptions{DeviceID: 20, DNSRegister: &tval})
	if got.DeviceID != 20 {
		t.Fatalf("DeviceID = %d, want 20", got.DeviceID)
	}
	if got.DNSRegister == nil || !*got.DNSRegister {
		t.Fatal("DNSRegister not forwarded")
	}
	if restEnrollOptsToApp(nil).DeviceID != 0 {
		t.Fatal("nil options name a device")
	}
}

// TestProtoEnrollOptsToApp_DeviceID verifies the gRPC (and QUIC/MCP)
// enroll request names the device the enrollment is stamped on.
func TestProtoEnrollOptsToApp_DeviceID(t *testing.T) {
	if got := protoEnrollOptsToApp(&platformv1.BMCEnrollRequest{ProfileId: 7, DeviceId: 20}); got.DeviceID != 20 {
		t.Fatalf("DeviceID = %d, want 20", got.DeviceID)
	}
	if got := protoEnrollOptsToApp(&platformv1.BMCEnrollRequest{ProfileId: 7}); got.DeviceID != 0 {
		t.Fatalf("unset device_id: DeviceID = %d, want 0", got.DeviceID)
	}
}
