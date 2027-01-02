package grpc

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
)

// cov964Cause is the wrapped cause the typed-error tests unwrap to.
type cov964Cause struct{}

func (cov964Cause) Error() string { return "backend down" }

func TestCov964_TypedErrorMessages(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"attestation with cause", ErrAttestationOperationFailed{Operation: "quote", Cause: cov964Cause{}}, "attestation operation quote failed: backend down"},
		{"attestation without cause", ErrAttestationOperationFailed{Operation: "quote"}, "attestation operation quote failed"},
		{"attestation unavailable", ErrAttestationServiceUnavailable{}, "attestation service is unavailable"},
		{"sdn bridge not found", ErrSDNBridgeNotFound{BridgeName: "br0"}, "bridge not found: br0"},
		{"sdn port not found", ErrSDNPortNotFound{PortName: "eth1"}, "port not found: eth1"},
		{"sdn bridge exists", ErrSDNBridgeAlreadyExists{BridgeName: "br0"}, "bridge already exists: br0"},
		{"sdn port exists", ErrSDNPortAlreadyExists{PortName: "eth1"}, "port already exists: eth1"},
		{"sdn invalid request", ErrSDNInvalidRequest{Reason: "empty name"}, "invalid request: empty name"},
		{"sdn op with cause", ErrSDNOperationFailed{Operation: "add-flow", Cause: cov964Cause{}}, "SDN operation add-flow failed: backend down"},
		{"sdn op without cause", ErrSDNOperationFailed{Operation: "add-flow"}, "SDN operation add-flow failed"},
		{"authz check with cause", ErrAuthorizationCheckFailed{Method: "/svc/M", Cause: cov964Cause{}}, "authorization check failed for /svc/M: backend down"},
		{"authz check without cause", ErrAuthorizationCheckFailed{Method: "/svc/M"}, "authorization check failed for /svc/M"},
		{"proxy op with cause", ErrProxyOperationFailed{Operation: "list", Cause: cov964Cause{}}, "proxy operation list failed: backend down"},
		{"proxy op without cause", ErrProxyOperationFailed{Operation: "list"}, "proxy operation list failed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.err.Error())
		})
	}
}

func TestCov964_TypedErrorsUnwrapToCause(t *testing.T) {
	tests := []struct {
		name string
		err  error
	}{
		{"attestation", ErrAttestationOperationFailed{Operation: "quote", Cause: cov964Cause{}}},
		{"authorization check", ErrAuthorizationCheckFailed{Method: "/svc/M", Cause: cov964Cause{}}},
		{"proxy", ErrProxyOperationFailed{Operation: "list", Cause: cov964Cause{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var cause cov964Cause
			assert.True(t, errors.As(tt.err, &cause))
			assert.True(t, errors.Is(tt.err, cov964Cause{}))
		})
	}

	t.Run("nil cause unwraps to nil", func(t *testing.T) {
		assert.Nil(t, errors.Unwrap(ErrAttestationOperationFailed{Operation: "quote"}))
		assert.Nil(t, errors.Unwrap(ErrAuthorizationCheckFailed{Method: "/svc/M"}))
		assert.Nil(t, errors.Unwrap(ErrProxyOperationFailed{Operation: "list"}))
	})
}
