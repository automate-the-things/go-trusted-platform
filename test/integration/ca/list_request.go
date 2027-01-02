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

//go:build integration

package ca

import (
	pb "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// pageOf returns the one-based page that starts at opts.Offset, or 0, the
// first page, when opts names no page size.
func pageOf(opts ListCertificatesOptions) uint32 {
	if opts.Limit <= 0 {
		return 0
	}
	return uint32(opts.Offset/opts.Limit) + 1
}

// listRequest is the proto request that gRPC, the Unix socket and QUIC send.
func listRequest(opts ListCertificatesOptions) *pb.ListCertificatesRequest {
	return &pb.ListCertificatesRequest{
		Pagination:   &pb.PaginationRequest{Page: pageOf(opts), PageSize: uint32(opts.Limit)},
		StatusFilter: parseCertificateStatus(opts.Status),
		IssuerFilter: opts.Issuer,
	}
}

// listResult reads the proto reply of gRPC, the Unix socket, QUIC and REST.
func listResult(resp *pb.ListCertificatesResponse) *ListCertificatesResult {
	result := &ListCertificatesResult{
		Certificates: make([]CertificateSummary, 0, len(resp.GetCertificates())),
		Total:        int32(resp.GetPagination().GetTotalItems()),
	}
	for _, cert := range resp.GetCertificates() {
		if cert != nil {
			result.Certificates = append(result.Certificates, *convertCertificateSummary(cert))
		}
	}
	return result
}
