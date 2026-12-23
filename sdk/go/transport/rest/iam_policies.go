package rest

import (
	"encoding/json"
	"errors"
	"net/http"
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
	policyName := pathParam{placeholder: "{id}", field: "policy_name", oneSegment: true}

	templatedRouteTable[platformv1.PlatformIAMService_CreatePolicy_FullMethodName] =
		tenantItemRoute(policies, http.MethodPost)
	listPolicies := tenantItemRoute(policies, http.MethodGet)
	listPolicies.queryParams = iamListPagination()
	templatedRouteTable[platformv1.PlatformIAMService_ListPolicies_FullMethodName] = listPolicies
	templatedRouteTable[platformv1.PlatformIAMService_GetPolicy_FullMethodName] =
		tenantItemRoute(policy, http.MethodGet, policyName)
	templatedRouteTable[platformv1.PlatformIAMService_UpdatePolicy_FullMethodName] =
		tenantItemRoute(policy, http.MethodPut, policyName)
	templatedRouteTable[platformv1.PlatformIAMService_DeletePolicy_FullMethodName] =
		tenantItemRoute(policy, http.MethodDelete, policyName)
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

// encodeCreateIAMPolicy renders CreateIAMPolicyRequest as the handler's
// CreatePolicyRequest, with spec_yaml as text. The tenant travels in the
// path.
func encodeCreateIAMPolicy(req *platformv1.CreateIAMPolicyRequest) (map[string]interface{}, error) {
	spec, err := policySpecText(req.GetSpecYaml())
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
// UpdatePolicyRequest. The handler changes every key the body names, so the
// body names a description or priority only when the caller set it (an empty
// or zero one included), and an empty spec_yaml and empty labels are left
// out. The tenant and the policy name travel in the path.
func encodeUpdateIAMPolicy(req *platformv1.UpdateIAMPolicyRequest) (map[string]interface{}, error) {
	body := map[string]interface{}{}
	if req.Description != nil {
		body["description"] = req.GetDescription()
	}
	if req.Priority != nil {
		body["priority"] = req.GetPriority()
	}
	if len(req.GetSpecYaml()) > 0 {
		spec, err := policySpecText(req.GetSpecYaml())
		if err != nil {
			return nil, err
		}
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
	spec, err := policySpecText(req.GetSpecYaml())
	if err != nil {
		return nil, err
	}
	return map[string]interface{}{"spec_yaml": spec}, nil
}

// policySpecText returns the policy document as the text a JSON string
// carries. encoding/json replaces bytes that are not UTF-8 with U+FFFD, which
// would store or validate a document the caller never supplied, so such a
// document is refused (InvalidArgument) before anything is sent.
func policySpecText(spec []byte) (string, error) {
	if !utf8.Valid(spec) {
		return "", errors.New("spec_yaml is not valid UTF-8 and cannot be sent unchanged")
	}
	return string(spec), nil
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
