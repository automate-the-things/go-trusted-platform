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

//go:build codec_msgpack

package daemon

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// TestDNSGetRecord_RefusesRecordTypeWithoutWireForm verifies that a stored
// record the wire form cannot carry is refused, not answered OK and empty.
func TestDNSGetRecord_RefusesRecordTypeWithoutWireForm(t *testing.T) {
	mock := NewMockDNSService()
	mock.GetRecordFunc = func(_ context.Context, name, _ string) (interface{}, error) {
		return &entities.SRVRecord{Name: name}, nil
	}
	handler := createDNSUnitTestHandler(mock)
	req := createDNSUnitTestRequest(t, quicwire.OpDNSGetRecord, &DNSGetRecordRequest{
		Zone:       "example.com.",
		Name:       "_ldap._tcp",
		RecordType: "SRV",
	})

	resp := handler.HandleRequest(context.Background(), req)
	if resp.Status != quicwire.StatusNotImplemented {
		t.Fatalf("status = %v, want %v", resp.Status, quicwire.StatusNotImplemented)
	}
}
