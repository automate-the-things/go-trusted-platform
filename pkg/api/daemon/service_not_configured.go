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

package daemon

import (
	"errors"
	"fmt"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
)

// ErrServiceNotConfigured reports that a service the daemon exposes on
// every transport has no backend on THIS node — the expected state for
// a role that does not host it (PXE and gatewayd live on the gateway
// role, so a control plane has neither).
//
// It is distinct from a configured service that is merely stopped: a
// stopped service is an operator-actionable condition on a node that
// does host it, and must keep surfacing as an error.
type ErrServiceNotConfigured struct {
	// Service is the platform service name as it appears in the REST
	// error envelope and on /api/v1/platform/service-registry.
	Service string
	// Detail is operator-facing prose. It is deliberately NOT part of
	// the contract — clients branch on the reason, never on this text.
	Detail string
}

func (e ErrServiceNotConfigured) Error() string {
	if e.Detail != "" {
		return e.Detail
	}
	return fmt.Sprintf("%s is not configured on this node", e.Service)
}

// GRPCStatus renders the error as the canonical status every transport
// carries: codes.Unavailable (REST 503) plus a google.rpc.ErrorInfo
// detail holding response.ReasonServiceNotConfigured and the service
// name.
//
// The detail is what lets a caller tell "this node does not host the
// service" from "the service is down", and unlike a typed Go error it
// survives the gRPC wire, so gRPC, QUIC and MCP clients read the same
// discriminator the WebUI reads over REST.
func (e ErrServiceNotConfigured) GRPCStatus() *status.Status {
	st := status.New(codes.Unavailable, e.Error())
	withDetails, err := st.WithDetails(&errdetails.ErrorInfo{
		Reason: response.ReasonServiceNotConfigured,
		Domain: response.ErrorInfoDomain,
		Metadata: map[string]string{
			"service": e.Service,
		},
	})
	if err != nil {
		// WithDetails only fails if the detail cannot be marshalled,
		// which cannot happen for a fixed ErrorInfo. Answering without
		// the detail still yields the right status class.
		return st
	}
	return withDetails
}

// serviceNotConfigured returns the error a gRPC handler yields when its
// backend is absent on this node.
func serviceNotConfigured(service, detail string) error {
	return ErrServiceNotConfigured{Service: service, Detail: detail}.GRPCStatus().Err()
}

// notConfiguredService returns the service whose absence on this node err
// states, and false for any other error, a service that is down included.
func notConfiguredService(err error) (string, bool) {
	var absent ErrServiceNotConfigured
	switch {
	case errors.As(err, &absent):
		return absent.Service, true
	case errors.Is(err, ErrCeremonyNotConfigured):
		return "ceremony", true
	case errors.Is(err, ErrFIDO2NotConfigured):
		return "fido2", true
	case errors.Is(err, ErrLUKSNotConfigured):
		return "luks", true
	case errors.Is(err, ErrPIVNotConfigured):
		return "piv", true
	}
	for _, detail := range status.Convert(err).Details() {
		info, ok := detail.(*errdetails.ErrorInfo)
		if ok && info.GetReason() == response.ReasonServiceNotConfigured && info.GetDomain() == response.ErrorInfoDomain {
			return info.GetMetadata()["service"], true
		}
	}
	return "", false
}

// restErrorBody returns the body with which the REST handlers of this package
// answer err: its message and, for a service that is not configured on this
// node, the reason and the service that the same answer carries over gRPC.
func restErrorBody(err error) map[string]string {
	body := map[string]string{"error": err.Error()}
	if service, absent := notConfiguredService(err); absent {
		body["reason"] = response.ReasonServiceNotConfigured
		body["service"] = service
	}
	return body
}

// The operator-facing details of a gateway backend this node lacks: none is
// wired, or the gatewayd datapath child answers that it has none.
const (
	lbNotConfiguredDetail    = "load balancer not configured on this node"
	nat64NotConfiguredDetail = "nat64 translator not configured on this node"
	perfNotConfiguredDetail  = "gateway perf service not configured on this node"
)

// gatewayBackendAbsent reports whether err is a gateway backend saying the
// node does not have the service, as a datapath child running without an OVS
// runtime does for perf. A child that is stopped or unreachable does not.
func gatewayBackendAbsent(err error) bool {
	var notActive *gateway.ErrServiceNotActive
	return errors.As(err, &notActive) && notActive.NotConfigured
}
