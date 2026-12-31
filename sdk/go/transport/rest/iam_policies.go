package rest

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"google.golang.org/protobuf/proto"
)

// Policy RPCs use the tenant-scoped routes registered by the IAM webservice.
// Create, Get and Update return a bare policy with textual YAML, while List
// and Delete return the generated protojson responses.
func init() {
	const policies = "/api/v1/iam/tenants/{tenant}/policies"
	const policy = policies + "/{id}"
	name := pathParam{placeholder: "{id}", field: "policy_name", encode: func(v protoreflect.Value) string {
		// Mux redirects dot segments to a different resource.
		if v.String() == "." || v.String() == ".." {
			return ""
		}
		return v.String()
	}}
	create := platformv1.PlatformIAMService_CreatePolicy_FullMethodName
	update := platformv1.PlatformIAMService_UpdatePolicy_FullMethodName
	validate := platformv1.PlatformIAMService_ValidatePolicy_FullMethodName
	test := platformv1.PlatformIAMService_TestPolicy_FullMethodName
	get := platformv1.PlatformIAMService_GetPolicy_FullMethodName

	templatedRouteTable[create] = tenantItemRoute(policies, http.MethodPost)
	templatedRouteTable[get] = tenantItemRoute(policy, http.MethodGet, name)
	list := tenantItemRoute(policies, http.MethodGet)
	list.queryParams = iamListParams()
	templatedRouteTable[platformv1.PlatformIAMService_ListPolicies_FullMethodName] = list
	templatedRouteTable[platformv1.PlatformIAMService_ListTenants_FullMethodName] = templatedRoute{
		path: "/api/v1/iam/tenants", method: http.MethodGet, queryParams: iamListParams(),
	}
	templatedRouteTable[update] = tenantItemRoute(policy, http.MethodPut, name)
	templatedRouteTable[platformv1.PlatformIAMService_DeletePolicy_FullMethodName] = tenantItemRoute(policy, http.MethodDelete, name)
	templatedRouteTable[validate] = tenantItemRoute(policies+"/validate", http.MethodPost)
	templatedRouteTable[test] = tenantItemRoute(policies+"/test", http.MethodPost)

	restRequestEncoders[create] = requestEncoder(create, func(req *platformv1.CreateIAMPolicyRequest) (map[string]interface{}, error) {
		if !utf8.Valid(req.GetSpecYaml()) {
			return nil, fmt.Errorf("CreatePolicy: spec_yaml must be valid UTF-8")
		}
		return map[string]interface{}{
			"name":        req.GetName(),
			"description": req.GetDescription(),
			"priority":    req.GetPriority(),
			"spec_yaml":   string(req.GetSpecYaml()),
			"labels":      req.GetLabels(),
		}, nil
	})
	restRequestEncoders[update] = requestEncoder(update, func(req *platformv1.UpdateIAMPolicyRequest) (map[string]interface{}, error) {
		if !utf8.Valid(req.GetSpecYaml()) {
			return nil, fmt.Errorf("UpdatePolicy: spec_yaml must be valid UTF-8")
		}
		return map[string]interface{}{
			"description": req.GetDescription(),
			"priority":    req.GetPriority(),
			"spec_yaml":   string(req.GetSpecYaml()),
			"labels":      req.GetLabels(),
		}, nil
	})
	restRequestEncoders[validate] = requestEncoder(validate, func(req *platformv1.ValidateIAMPolicyRequest) (map[string]interface{}, error) {
		if !utf8.Valid(req.GetSpecYaml()) {
			return nil, fmt.Errorf("ValidatePolicy: spec_yaml must be valid UTF-8")
		}
		return map[string]interface{}{"spec_yaml": string(req.GetSpecYaml())}, nil
	})

	for _, method := range []string{create, get, update} {
		restResponseDecoders[method] = resourceReplyDecoder(method, "policy", decodeIAMPolicy)
	}
	restResponseDecoders[validate] = wireDecoder(validate, func(raw []byte) (*platformv1.ValidateIAMPolicyResponse, error) {
		out := &platformv1.ValidateIAMPolicyResponse{}
		if err := reportJSON.Unmarshal(raw, out); err != nil {
			return nil, ErrUnmarshalFailed{Err: err}
		}
		return out, nil
	})
	restResponseDecoders[test] = wireDecoder(test, func(raw []byte) (*platformv1.TestIAMPolicyResponse, error) {
		out := &platformv1.TestIAMPolicyResponse{}
		if err := reportJSON.Unmarshal(raw, out); err != nil {
			return nil, ErrUnmarshalFailed{Err: err}
		}
		return out, nil
	})
}

// IAM parses limit and offset as signed 32-bit integers.
func iamListParams() []queryParam {
	return []queryParam{
		{name: "limit", field: "pagination.page_size", encode: func(v protoreflect.Value) string {
			size := min(paginationInt(v), iamMaxPageSize)
			if size == 0 {
				return ""
			}
			return strconv.FormatInt(size, 10)
		}},
		{name: "offset", field: "pagination", encode: paginationOffset, validate: func(v protoreflect.Value) error {
			offset := paginationOffset(v)
			if offset == "" {
				return nil
			}
			if _, err := strconv.ParseInt(offset, 10, 32); err != nil {
				return status.Errorf(codes.InvalidArgument, "IAM pagination offset: %v", err)
			}
			return nil
		}},
	}
}

// decodeIAMPolicy converts the textual spec to the proto JSON bytes encoding,
// then lets protojson decode the policy's other fields, including timestamps.
func decodeIAMPolicy(raw []byte) (proto.Message, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	if spec, ok := fields["spec_yaml"]; ok {
		var yaml string
		if err := json.Unmarshal(spec, &yaml); err != nil {
			return nil, ErrUnmarshalFailed{Err: err}
		}
		encoded, err := json.Marshal([]byte(yaml))
		if err != nil {
			return nil, ErrUnmarshalFailed{Err: err}
		}
		fields["spec_yaml"] = encoded
	}
	data, err := json.Marshal(fields)
	if err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	out := &platformv1.IAMPolicy{}
	if err := reportJSON.Unmarshal(data, out); err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	return out, nil
}
