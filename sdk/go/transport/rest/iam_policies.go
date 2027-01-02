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
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// The IAM policy methods are served on the tenant-scoped policy tree of the
// webservice (pkg/webservice/v1/rest/iam/router.go, registerPolicyRoutes):
//
//	POST   /api/v1/iam/tenants/{tenant}/policies
//	GET    /api/v1/iam/tenants/{tenant}/policies
//	GET    /api/v1/iam/tenants/{tenant}/policies/{id}
//	PUT    /api/v1/iam/tenants/{tenant}/policies/{id}
//	DELETE /api/v1/iam/tenants/{tenant}/policies/{id}
//	POST   /api/v1/iam/tenants/{tenant}/policies/validate
//	POST   /api/v1/iam/tenants/{tenant}/policies/test
//
// The request's tenant_id fills {tenant} and its policy_name fills {id}.
//
// The handlers read and answer spec_yaml as a plain JSON string, while the
// proto field is bytes, which encoding/json and protojson both carry as
// base64. Create, Update and Validate therefore send their bodies through
// an encoder that writes the text, and the bare policy that Create, Get and
// Update answer is decoded with spec_yaml taken as text and put under
// IAMPolicyResponse.policy. Validate and Test answer bare objects whose
// field names match their proto replies. List and Delete answer the proto
// reply as protojson and decode generically.
func init() {
	const (
		policies = "/api/v1/iam/tenants/{tenant}/policies"
		policy   = policies + "/{id}"
	)
	policyName := pathParam{placeholder: "{id}", field: "policy_name"}

	// The server creates a policy of any non-empty name, and one that no path
	// can carry could not be read or deleted over REST.
	createPolicy := tenantItemRoute(policies, http.MethodPost)
	createPolicy.checkRequest = checkCreateIAMPolicy
	templatedRouteTable[platformv1.PlatformIAMService_CreatePolicy_FullMethodName] = createPolicy
	listPolicies := tenantItemRoute(policies, http.MethodGet)
	listPolicies.queryParams = iamPageParams
	templatedRouteTable[platformv1.PlatformIAMService_ListPolicies_FullMethodName] = listPolicies
	getPolicy := tenantItemRoute(policy, http.MethodGet, policyName)
	getPolicy.checkRequest = iamPolicyNameCheck(platformv1.PlatformIAMService_GetPolicy_FullMethodName,
		policyName.field, (*platformv1.GetIAMPolicyRequest).GetPolicyName)
	templatedRouteTable[platformv1.PlatformIAMService_GetPolicy_FullMethodName] = getPolicy
	updatePolicy := tenantItemRoute(policy, http.MethodPut, policyName)
	updatePolicy.checkRequest = iamPolicyNameCheck(platformv1.PlatformIAMService_UpdatePolicy_FullMethodName,
		policyName.field, (*platformv1.UpdateIAMPolicyRequest).GetPolicyName)
	templatedRouteTable[platformv1.PlatformIAMService_UpdatePolicy_FullMethodName] = updatePolicy
	deletePolicy := tenantItemRoute(policy, http.MethodDelete, policyName)
	deletePolicy.checkRequest = iamPolicyNameCheck(platformv1.PlatformIAMService_DeletePolicy_FullMethodName,
		policyName.field, (*platformv1.DeleteIAMPolicyRequest).GetPolicyName)
	templatedRouteTable[platformv1.PlatformIAMService_DeletePolicy_FullMethodName] = deletePolicy
	templatedRouteTable[platformv1.PlatformIAMService_ValidatePolicy_FullMethodName] =
		tenantItemRoute(policies+"/validate", http.MethodPost)
	templatedRouteTable[platformv1.PlatformIAMService_TestPolicy_FullMethodName] =
		tenantItemRoute(policies+"/test", http.MethodPost)

	restRequestEncoders[platformv1.PlatformIAMService_CreatePolicy_FullMethodName] =
		requestEncoder(platformv1.PlatformIAMService_CreatePolicy_FullMethodName, encodeCreateIAMPolicy)
	restRequestEncoders[platformv1.PlatformIAMService_UpdatePolicy_FullMethodName] =
		requestEncoder(platformv1.PlatformIAMService_UpdatePolicy_FullMethodName, encodeUpdateIAMPolicy)
	restRequestEncoders[platformv1.PlatformIAMService_ValidatePolicy_FullMethodName] =
		requestEncoder(platformv1.PlatformIAMService_ValidatePolicy_FullMethodName, encodeValidateIAMPolicy)

	for _, method := range []string{
		platformv1.PlatformIAMService_CreatePolicy_FullMethodName,
		platformv1.PlatformIAMService_GetPolicy_FullMethodName,
		platformv1.PlatformIAMService_UpdatePolicy_FullMethodName,
	} {
		restResponseDecoders[method] = resourceReplyDecoder(method, "policy", decodeIAMPolicy)
	}
	restResponseDecoders[platformv1.PlatformIAMService_ValidatePolicy_FullMethodName] =
		wireDecoder(platformv1.PlatformIAMService_ValidatePolicy_FullMethodName, decodeIAMValidatePolicy)
	restResponseDecoders[platformv1.PlatformIAMService_TestPolicy_FullMethodName] =
		wireDecoder(platformv1.PlatformIAMService_TestPolicy_FullMethodName, decodeIAMTestPolicy)
}

// iamPolicyNameCheck returns a route's checkRequest that refuses a policy
// name that is not valid UTF-8 or that no path can carry. encoding/json would
// replace the invalid bytes in the body of Create, and the server would store
// another name than the one the other methods put in the path. name reads the
// field of that name from the request.
func iamPolicyNameCheck[M proto.Message](method, field string, name func(M) string) func(interface{}) (proto.Message, error) {
	return func(args interface{}) (proto.Message, error) {
		in, ok := args.(M)
		if !ok {
			return nil, ErrUnexpectedRequestType{Method: method}
		}
		n := name(in)
		if !utf8.ValidString(n) {
			return nil, errIAMPolicyNameNotUTF8{field: field, name: n}
		}
		if !isIAMPolicyPathSegment(n) {
			return nil, errIAMPolicyNameNotPathSegment{field: field, name: n}
		}
		return in, nil
	}
}

// checkCreateIAMPolicy is the checkRequest of Create. Only the body carries
// the name there, so no path parameter refuses an empty one.
func checkCreateIAMPolicy(args interface{}) (proto.Message, error) {
	const field = "name"
	checked, err := iamPolicyNameCheck(platformv1.PlatformIAMService_CreatePolicy_FullMethodName,
		field, (*platformv1.CreateIAMPolicyRequest).GetName)(args)
	if err != nil {
		return nil, err
	}
	if checked.(*platformv1.CreateIAMPolicyRequest).GetName() == "" {
		return nil, errIAMPolicyNameNotSet{field: field}
	}
	return checked, nil
}

// errIAMPolicyNameNotSet is an empty policy name in a request that carries
// the name in its body. Callers receive it as codes.InvalidArgument.
type errIAMPolicyNameNotSet struct {
	field string
}

// Error implements the error interface.
func (e errIAMPolicyNameNotSet) Error() string {
	return e.field + " is not set"
}

// isIAMPolicyPathSegment reports whether name keeps its place in the policy
// path. The webservice's router decodes the path, resolves ".", ".." and
// empty segments in it and redirects to the result, so a request for "." or
// "a/.." would be answered by another route. An empty name passes:
// checkCreateIAMPolicy refuses it for Create, and the path parameter of the
// other routes refuses it as not set.
func isIAMPolicyPathSegment(name string) bool {
	return name == "" || path.Clean("/"+name) == "/"+name
}

// errIAMPolicyNameNotPathSegment is a policy name that a router resolves to
// another path. Callers receive it as codes.InvalidArgument.
type errIAMPolicyNameNotPathSegment struct {
	field string
	name  string
}

// Error implements the error interface.
func (e errIAMPolicyNameNotPathSegment) Error() string {
	return fmt.Sprintf("%s %q cannot be used as a path segment", e.field, e.name)
}

// errIAMPolicyNameNotUTF8 is a policy name that JSON cannot carry unchanged.
// Callers receive it as codes.InvalidArgument.
type errIAMPolicyNameNotUTF8 struct {
	field string
	name  string
}

// Error implements the error interface.
func (e errIAMPolicyNameNotUTF8) Error() string {
	return fmt.Sprintf("%s %q is not valid UTF-8", e.field, e.name)
}

// iamPolicySpecText returns a policy document as the text the handlers read.
// Bytes that are not UTF-8 are refused, because encoding/json would replace
// them and the server would store another document.
func iamPolicySpecText(spec []byte) (string, error) {
	if !utf8.Valid(spec) {
		return "", errIAMPolicySpecNotUTF8{}
	}
	return string(spec), nil
}

// errIAMPolicySpecNotUTF8 is a policy document that JSON cannot carry
// unchanged. Callers receive it as codes.InvalidArgument.
type errIAMPolicySpecNotUTF8 struct{}

// Error implements the error interface.
func (errIAMPolicySpecNotUTF8) Error() string {
	return "spec_yaml is not valid UTF-8"
}

// encodeCreateIAMPolicy renders CreateIAMPolicyRequest as the handler's
// CreatePolicyRequest, with spec_yaml as text. The tenant travels in the
// path.
func encodeCreateIAMPolicy(req *platformv1.CreateIAMPolicyRequest) (map[string]interface{}, error) {
	spec, err := iamPolicySpecText(req.GetSpecYaml())
	if err != nil {
		return nil, err
	}
	body := map[string]interface{}{
		"name":      req.GetName(),
		"spec_yaml": spec,
	}
	if req.GetDescription() != "" {
		body["description"] = req.GetDescription()
	}
	if req.GetPriority() != 0 {
		body["priority"] = req.GetPriority()
	}
	if len(req.GetLabels()) > 0 {
		body["labels"] = req.GetLabels()
	}
	return body, nil
}

// encodeUpdateIAMPolicy renders UpdateIAMPolicyRequest as the handler's
// UpdatePolicyRequest. The handler changes every key the body names, so an
// empty description, a zero priority, an empty spec_yaml and empty labels
// are left out: an update changes only what the caller set. The tenant and
// the policy name travel in the path.
func encodeUpdateIAMPolicy(req *platformv1.UpdateIAMPolicyRequest) (map[string]interface{}, error) {
	spec, err := iamPolicySpecText(req.GetSpecYaml())
	if err != nil {
		return nil, err
	}
	body := map[string]interface{}{}
	if req.GetDescription() != "" {
		body["description"] = req.GetDescription()
	}
	if req.GetPriority() != 0 {
		body["priority"] = req.GetPriority()
	}
	if spec != "" {
		body["spec_yaml"] = spec
	}
	if len(req.GetLabels()) > 0 {
		body["labels"] = req.GetLabels()
	}
	return body, nil
}

// encodeValidateIAMPolicy renders ValidateIAMPolicyRequest as the handler's
// ValidatePolicyRequest, with spec_yaml as text.
func encodeValidateIAMPolicy(req *platformv1.ValidateIAMPolicyRequest) (map[string]interface{}, error) {
	spec, err := iamPolicySpecText(req.GetSpecYaml())
	if err != nil {
		return nil, err
	}
	return map[string]interface{}{"spec_yaml": spec}, nil
}

// decodeIAMPolicy decodes the bare policy the handlers answer. spec_yaml is
// a plain string there, which protojson would read as base64, so it is
// taken out of the object first and set from the string.
func decodeIAMPolicy(raw []byte) (proto.Message, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	var spec string
	if encoded, ok := fields["spec_yaml"]; ok {
		if err := json.Unmarshal(encoded, &spec); err != nil {
			return nil, ErrUnmarshalFailed{Err: err}
		}
		delete(fields, "spec_yaml")
	}
	others, err := json.Marshal(fields)
	if err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	out := &platformv1.IAMPolicy{}
	if err := reportJSON.Unmarshal(others, out); err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	if spec != "" {
		out.SpecYaml = []byte(spec)
	}
	return out, nil
}

// decodeIAMValidatePolicy reads the bare validate reply into its proto
// reply.
func decodeIAMValidatePolicy(raw []byte) (*platformv1.ValidateIAMPolicyResponse, error) {
	out := &platformv1.ValidateIAMPolicyResponse{}
	if err := reportJSON.Unmarshal(raw, out); err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	return out, nil
}

// decodeIAMTestPolicy reads the bare test reply into its proto reply.
func decodeIAMTestPolicy(raw []byte) (*platformv1.TestIAMPolicyResponse, error) {
	out := &platformv1.TestIAMPolicyResponse{}
	if err := reportJSON.Unmarshal(raw, out); err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	return out, nil
}
