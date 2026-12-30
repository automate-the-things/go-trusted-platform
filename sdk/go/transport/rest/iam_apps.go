// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package rest

import (
	"fmt"
	"math"
	"net/http"
	"strconv"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// The IAM app methods are served on the tenant-scoped app tree of the
// webservice (pkg/webservice/v1/rest/iam/router.go, registerAppRoutes):
//
//	POST   /api/v1/iam/tenants/{tenant}/apps
//	GET    /api/v1/iam/tenants/{tenant}/apps
//	GET    /api/v1/iam/tenants/{tenant}/apps/{id}
//	PUT    /api/v1/iam/tenants/{tenant}/apps/{id}
//	DELETE /api/v1/iam/tenants/{tenant}/apps/{id}
//	POST   /api/v1/iam/tenants/{tenant}/apps/{id}/rotate
//
// The request's tenant_id fills {tenant} and its client_id fills {id}.
//
// Register, Get and Update answer a bare AppResponse whose field names match
// IAMApp; it is put under IAMAppResponse.app. List and Delete answer the
// proto reply as protojson and decode generically. Rotate answers a bare
// RotateSecretResponse whose field names match RotateIAMAppSecretResponse.
func init() {
	const (
		apps = "/api/v1/iam/tenants/{tenant}/apps"
		app  = apps + "/{id}"
	)
	clientID := pathParam{placeholder: "{id}", field: "client_id"}

	templatedRouteTable[platformv1.PlatformIAMService_RegisterApp_FullMethodName] =
		tenantItemRoute(apps, http.MethodPost)
	listApps := tenantItemRoute(apps, http.MethodGet)
	listApps.queryParams = iamPageParams
	templatedRouteTable[platformv1.PlatformIAMService_ListApps_FullMethodName] = listApps
	templatedRouteTable[platformv1.PlatformIAMService_GetApp_FullMethodName] =
		tenantItemRoute(app, http.MethodGet, clientID)
	templatedRouteTable[platformv1.PlatformIAMService_UpdateApp_FullMethodName] =
		tenantItemRoute(app, http.MethodPut, clientID)
	templatedRouteTable[platformv1.PlatformIAMService_DeleteApp_FullMethodName] =
		tenantItemRoute(app, http.MethodDelete, clientID)
	templatedRouteTable[platformv1.PlatformIAMService_RotateAppSecret_FullMethodName] =
		tenantItemRoute(app+"/rotate", http.MethodPost, clientID)

	decodeApp := iamResourceDecoder(func() proto.Message { return &platformv1.IAMApp{} })
	for _, method := range []string{
		platformv1.PlatformIAMService_RegisterApp_FullMethodName,
		platformv1.PlatformIAMService_GetApp_FullMethodName,
		platformv1.PlatformIAMService_UpdateApp_FullMethodName,
	} {
		restResponseDecoders[method] = resourceReplyDecoder(method, "app", decodeApp)
	}

	restResponseDecoders[platformv1.PlatformIAMService_RotateAppSecret_FullMethodName] =
		wireDecoder(platformv1.PlatformIAMService_RotateAppSecret_FullMethodName, decodeIAMRotateAppSecret)
}

// decodeIAMRotateAppSecret reads the bare rotate reply into its proto reply.
func decodeIAMRotateAppSecret(raw []byte) (*platformv1.RotateIAMAppSecretResponse, error) {
	out := &platformv1.RotateIAMAppSecretResponse{}
	if err := reportJSON.Unmarshal(raw, out); err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	return out, nil
}

// iamDefaultPageSize and iamMaxPageSize mirror the IAM handlers'
// defaultLimit and maxLimit (pkg/webservice/v1/rest/iam/handlers.go): a
// missing limit lists 50 apps and a limit above 1000 lists 1000.
const (
	iamDefaultPageSize int64 = 50
	iamMaxPageSize     int64 = 1000
)

// iamPageParams are the query parameters of every IAM list that pages:
// tenants, applications and policies. The limit is the page size as the
// caller gave it; the server applies its own maximum.
var iamPageParams = []queryParam{
	{name: "limit", field: "pagination.page_size"},
	{name: "offset", field: "pagination", encode: paginationOffset, check: checkPagination},
}

// paginationOffset renders a 1-based PaginationRequest page as the
// zero-based row offset the IAM handlers read (getPaginationParams):
// (page-1)*page_size, using the page size the server applies. No page size
// means the server's 50, and sizes above 1000 count as 1000. The first page
// sends no offset.
func paginationOffset(v protoreflect.Value) string {
	offset := paginationRowOffset(v)
	if offset == 0 {
		return ""
	}
	return strconv.FormatInt(offset, 10)
}

// errPaginationOffsetOutOfRange reports a page whose row offset is above
// the largest one the IAM handlers read, a signed 32-bit integer.
type errPaginationOffsetOutOfRange struct {
	Offset int64
}

// Error implements the error interface.
func (e errPaginationOffsetOutOfRange) Error() string {
	return fmt.Sprintf("pagination offset %d exceeds the maximum %d", e.Offset, math.MaxInt32)
}

// errPaginationSizeOutOfRange reports a page size above the largest limit
// the IAM handlers read, a signed 32-bit integer.
type errPaginationSizeOutOfRange struct {
	Size int64
}

// Error implements the error interface.
func (e errPaginationSizeOutOfRange) Error() string {
	return fmt.Sprintf("pagination page size %d exceeds the maximum %d", e.Size, math.MaxInt32)
}

// checkPagination refuses a page whose size or row offset does not fit the
// signed 32-bit limit and offset the IAM handlers read.
func checkPagination(v protoreflect.Value) error {
	m := v.Message()
	size := paginationInt(m.Get(m.Descriptor().Fields().ByName("page_size")))
	if size > math.MaxInt32 {
		return errPaginationSizeOutOfRange{Size: size}
	}
	if offset := paginationRowOffset(v); offset > math.MaxInt32 {
		return errPaginationOffsetOutOfRange{Offset: offset}
	}
	return nil
}

// paginationRowOffset computes the row offset paginationOffset renders; 0
// for the first page.
func paginationRowOffset(v protoreflect.Value) int64 {
	m := v.Message()
	fields := m.Descriptor().Fields()
	page := paginationInt(m.Get(fields.ByName("page")))
	size := paginationInt(m.Get(fields.ByName("page_size")))
	if page <= 1 {
		return 0
	}
	if size <= 0 {
		size = iamDefaultPageSize
	}
	if size > iamMaxPageSize {
		size = iamMaxPageSize
	}
	return (page - 1) * size
}

// paginationInt reads a PaginationRequest number field whatever its
// integer kind: protoreflect panics on Int() of an unsigned value.
func paginationInt(v protoreflect.Value) int64 {
	switch n := v.Interface().(type) {
	case int32:
		return int64(n)
	case int64:
		return n
	case uint32:
		return int64(n)
	case uint64:
		return int64(n)
	default:
		return 0
	}
}
