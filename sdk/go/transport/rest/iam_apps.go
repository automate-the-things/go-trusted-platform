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
	listApps.queryParams = iamListPagination()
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

// iamListPagination maps a PaginationRequest to the limit and offset query
// parameters the IAM list handlers read (getPaginationParams). The handlers
// parse both as int32 and fall back to their defaults on overflow, so the
// limit is sent capped at the server's maximum and an offset past int32 is
// refused: either would otherwise list the wrong page.
func iamListPagination() []queryParam {
	return []queryParam{
		{name: "limit", field: "pagination", encode: paginationLimit},
		{name: "offset", field: "pagination", encode: paginationOffset, check: checkPaginationOffset},
	}
}

// paginationLimit renders the page size, with sizes above 1000 sent as 1000.
// No page size sends no limit.
func paginationLimit(v protoreflect.Value) string {
	size := paginationField(v, "page_size")
	if size <= 0 {
		return ""
	}
	return strconv.FormatInt(min(size, iamMaxPageSize), 10)
}

// paginationOffset renders a 1-based PaginationRequest page as the
// zero-based row offset the IAM handlers read. The first page sends no
// offset.
func paginationOffset(v protoreflect.Value) string {
	offset := paginationRowOffset(v)
	if offset == 0 {
		return ""
	}
	return strconv.FormatInt(offset, 10)
}

// checkPaginationOffset refuses a page whose row offset the handlers cannot
// parse.
func checkPaginationOffset(v protoreflect.Value) error {
	if offset := paginationRowOffset(v); offset > math.MaxInt32 {
		return fmt.Errorf("pagination page %d starts at row %d, past the last row %d the server can address",
			paginationField(v, "page"), offset, math.MaxInt32)
	}
	return nil
}

// paginationRowOffset is (page-1)*page_size, using the page size the server
// applies: no page size means the server's 50, and sizes above 1000 count as
// 1000.
func paginationRowOffset(v protoreflect.Value) int64 {
	page, size := paginationField(v, "page"), paginationField(v, "page_size")
	if page <= 1 {
		return 0
	}
	if size <= 0 {
		size = iamDefaultPageSize
	}
	return (page - 1) * min(size, iamMaxPageSize)
}

// paginationField reads a number field of a PaginationRequest value.
func paginationField(v protoreflect.Value, name protoreflect.Name) int64 {
	m := v.Message()
	return paginationInt(m.Get(m.Descriptor().Fields().ByName(name)))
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
