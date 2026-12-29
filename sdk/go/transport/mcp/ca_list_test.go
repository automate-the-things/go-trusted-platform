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

package mcp

import (
	"errors"
	"reflect"
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// The daemon side, the real ca_list tool, is tested in pkg/api/daemon.
func TestBuildCAListArgs(t *testing.T) {
	build, ok := mcpArgBuilders[platformv1.CAService_ListCertificates_FullMethodName]
	if !ok {
		t.Fatal("no MCP argument builder for ListCertificates")
	}

	got, err := build(&platformv1.ListCertificatesRequest{
		Pagination:   &platformv1.PaginationRequest{Page: 2, PageSize: 50},
		StatusFilter: platformv1.CertificateStatus_CERTIFICATE_STATUS_REVOKED,
		TypeFilter:   platformv1.CertificateType_CERTIFICATE_TYPE_SERVER,
		IssuerFilter: "Root",
		Selector:     &platformv1.LabelSelector{MatchLabels: map[string]string{"env": "prod"}},
	})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	want := map[string]interface{}{
		"page": uint32(2), "limit": uint32(50),
		"status": "CERTIFICATE_STATUS_REVOKED", "type": "CERTIFICATE_TYPE_SERVER", "issuer": "Root",
		"selector": map[string]interface{}{
			"match_labels":      map[string]string{"env": "prod"},
			"match_expressions": []string(nil),
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("args = %v, want %v", got, want)
	}

	got, err = build(&platformv1.ListCertificatesRequest{})
	if err != nil || len(got) != 0 {
		t.Errorf("empty request: args = %v, err = %v, want none", got, err)
	}

	var wrong ErrUnexpectedArgsType
	if _, err := build(&platformv1.SignCSRRequest{}); !errors.As(err, &wrong) {
		t.Errorf("wrong args type: got %v, want ErrUnexpectedArgsType", err)
	}
}
