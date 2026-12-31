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

package certlist

import (
	"net/url"
	"strconv"
	"strings"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// RequestFromQuery reads the query of GET /api/v1/ca/certificates: page,
// page_size (or limit, the name the JavaScript SDK sends), status_filter,
// type_filter, issuer_filter and selector. A value it cannot read, and the
// withdrawn cursor, are InvalidArgument errors that name the parameter.
func RequestFromQuery(query url.Values) (*platformv1.ListCertificatesRequest, error) {
	if query.Has("cursor") {
		return nil, status.Error(codes.InvalidArgument, "cursor is not supported: use page and page_size")
	}
	page, err := uintParam(query, "page")
	if err != nil {
		return nil, err
	}
	sizeName := "page_size"
	if !query.Has(sizeName) {
		sizeName = "limit"
	}
	pageSize, err := uintParam(query, sizeName)
	if err != nil {
		return nil, err
	}
	statusFilter, err := ParseStatus(query.Get("status_filter"))
	if err != nil {
		return nil, err
	}
	typeFilter, err := ParseType(query.Get("type_filter"))
	if err != nil {
		return nil, err
	}
	req := &platformv1.ListCertificatesRequest{
		Pagination:   &platformv1.PaginationRequest{Page: page, PageSize: pageSize},
		StatusFilter: statusFilter,
		TypeFilter:   typeFilter,
		IssuerFilter: query.Get("issuer_filter"),
	}
	if selector := query["selector"]; len(selector) > 0 {
		// List refuses it by name, as it does over every transport.
		req.Selector = &platformv1.LabelSelector{MatchExpressions: selector}
	}
	return req, nil
}

// ParseStatus reads a certificate status by its proto name, with or without
// the CERTIFICATE_STATUS_ prefix, in any case. Empty is no filter.
func ParseStatus(name string) (platformv1.CertificateStatus, error) {
	n, err := enumParam("status_filter", "CERTIFICATE_STATUS_", name, platformv1.CertificateStatus_value)
	return platformv1.CertificateStatus(n), err
}

// ParseType reads a certificate type by its proto name, with or without the
// CERTIFICATE_TYPE_ prefix, in any case. Empty is no filter.
func ParseType(name string) (platformv1.CertificateType, error) {
	n, err := enumParam("type_filter", "CERTIFICATE_TYPE_", name, platformv1.CertificateType_value)
	return platformv1.CertificateType(n), err
}

func enumParam(param, prefix, name string, values map[string]int32) (int32, error) {
	if name == "" {
		return 0, nil
	}
	n, ok := values[prefix+strings.TrimPrefix(strings.ToUpper(name), prefix)]
	if !ok {
		return 0, status.Errorf(codes.InvalidArgument, "%s %q is not known", param, name)
	}
	return n, nil
}

func uintParam(query url.Values, name string) (uint32, error) {
	value := query.Get(name)
	if value == "" {
		return 0, nil
	}
	n, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		return 0, status.Errorf(codes.InvalidArgument, "%s %q is not a page number or size: %v", name, value, err)
	}
	return uint32(n), nil
}
