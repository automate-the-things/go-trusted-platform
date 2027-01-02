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

package provider

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// WireVersion is the number of the platform's gRPC API contract that this
// suite checks. It equals WireVersion of the platform's package
// pkg/api/wireversion and rises with it.
const WireVersion uint32 = 2

// The names of the platform's checks that are not about one service.
const (
	CheckNodeAnswers    = "node-answers"
	CheckContractNumber = "contract-number"
	CheckNodeHealth     = "node-health"
	CheckComponents     = "component-health"
)

// serviceCheckPrefix begins the name of each check of one service.
const serviceCheckPrefix = "service/"

// The reason and domain of the google.rpc.ErrorInfo with which a node says
// that it does not host a service. They are part of the platform's contract;
// the text of the error is not.
const (
	reasonServiceNotConfigured = "SERVICE_NOT_CONFIGURED"
	errorInfoDomain            = "go-trusted-platform"
)

// HostingServices names the services a node that hosts workloads for others
// must have configured, by their name in the contract. Any other service may
// say that it is not configured.
//
// A workload of a tenant needs the daemon itself, the identities and tenants
// that own it (PlatformIAMService, TenantService), the compute service that
// runs it and the network it is attached to (ComputeService, SDNService). The
// tenant can trust the node only when the node proves what it booted and with
// which keys: TPMService, AttestationService, CAService and
// KeyManagementService.
var HostingServices = []string{
	"AttestationService",
	"CAService",
	"ComputeService",
	"KeyManagementService",
	"PlatformDaemon",
	"PlatformIAMService",
	"SDNService",
	"TPMService",
	"TenantService",
}

// PlatformChecks returns the platform's own checks: the node answers, its
// contract number is WireVersion, its health and that of its components is
// good, and each service of the contract answers or says that it is not
// configured.
func PlatformChecks() []Check {
	checks := []Check{
		{
			Name:        CheckNodeAnswers,
			Description: "the node answers on this transport",
			Run:         checkNodeAnswers,
		},
		{
			Name:        CheckContractNumber,
			Description: fmt.Sprintf("the node's contract number (wire_version) is %d", WireVersion),
			Run:         checkContractNumber,
		},
		{
			Name:        CheckNodeHealth,
			Description: "the node says that it is healthy",
			Run:         checkNodeHealth,
		},
		{
			Name:        CheckComponents,
			Description: "no component that the node names is degraded or unhealthy",
			Run:         checkComponents,
		},
	}
	for _, service := range contractServices() {
		checks = append(checks, serviceCheck(service, slices.Contains(HostingServices, service)))
	}
	return checks
}

// contractServices returns the names of the services of the platform's protos,
// sorted. It reads the descriptors, so a new service has a check at once.
func contractServices() []string {
	var names []string
	protoregistry.GlobalFiles.RangeFilesByPackage(platformv1.File_daemon_proto.Package(),
		func(file protoreflect.FileDescriptor) bool {
			for i := range file.Services().Len() {
				names = append(names, string(file.Services().Get(i).Name()))
			}
			return true
		})
	slices.Sort(names)
	return names
}

func checkNodeAnswers(ctx context.Context, node *Node) (string, error) {
	version, err := node.Client.Daemon().GetVersion(ctx, &platformv1.GetVersionRequest{})
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrUnreachable, err)
	}
	return "release " + version.GetVersion(), nil
}

func checkContractNumber(ctx context.Context, node *Node) (string, error) {
	version, err := node.Client.Daemon().GetVersion(ctx, &platformv1.GetVersionRequest{})
	if err != nil {
		return "", err
	}
	if got := version.GetWireVersion(); got != WireVersion {
		return "", &ContractNumberError{Got: got, Want: WireVersion}
	}
	return "", nil
}

// checkNodeHealth judges the node's summary of its health by itself. A failure
// also names the components that are not healthy, where the node sent any.
func checkNodeHealth(ctx context.Context, node *Node) (string, error) {
	health, err := node.Client.Daemon().GetHealth(ctx, &platformv1.GetHealthRequest{Detailed: true})
	if err != nil {
		return "", err
	}
	if health.GetStatus() != platformv1.HealthStatus_HEALTH_STATUS_HEALTHY {
		named, _ := notHealthy(health)
		return "", &UnhealthyError{Status: healthName(health.GetStatus()), Components: named}
	}
	return "", nil
}

// checkComponents judges the components that the node names. An answer without
// one says nothing about them, so the check is skipped.
func checkComponents(ctx context.Context, node *Node) (string, error) {
	health, err := node.Client.Daemon().GetHealth(ctx, &platformv1.GetHealthRequest{Detailed: true})
	if err != nil {
		return "", err
	}
	if len(health.GetComponents()) == 0 {
		return "", Skip(fmt.Sprintf("the node sent the health of no component over %s", node.Transport))
	}
	named, failed := notHealthy(health)
	if failed {
		return "", &UnhealthyError{Status: healthName(health.GetStatus()), Components: named}
	}
	return strings.Join(named, "; "), nil
}

// notHealthy describes each component that is not healthy. failed reports
// whether one of them is degraded or unhealthy.
func notHealthy(health *platformv1.GetHealthResponse) (named []string, failed bool) {
	for _, component := range health.GetComponents() {
		switch component.GetStatus() {
		case platformv1.HealthStatus_HEALTH_STATUS_HEALTHY:
			continue
		case platformv1.HealthStatus_HEALTH_STATUS_UNSPECIFIED:
			// The node counts a component without a result as neither good nor
			// bad, and so does the suite. The report names it.
		default:
			failed = true
		}
		named = append(named, strings.TrimSpace(fmt.Sprintf("%s is %s %s",
			component.GetName(), healthName(component.GetStatus()), component.GetMessage())))
	}
	return named, failed
}

// healthName returns the short name of a health status, such as "DEGRADED".
func healthName(s platformv1.HealthStatus) string {
	return strings.TrimPrefix(s.String(), "HEALTH_STATUS_")
}

// serviceCheck returns the check of one service of the contract.
func serviceCheck(service string, required bool) Check {
	description := service + " answers or says that it is not configured"
	if required {
		description = service + " is configured and answers"
	}
	return Check{
		Name:        serviceCheckPrefix + service,
		Description: description,
		Run: func(ctx context.Context, node *Node) (string, error) {
			q, ok := questions[service]
			if !ok {
				return "", &NoQuestionError{Service: service}
			}
			if reason := q.notAsked(service, node.Transport); reason != "" {
				return "", Skip(reason)
			}
			return judge(ctx, node, service, q, required, q.ask(ctx, node.Client))
		},
	}
}

// judge says what the answer to a service's question means.
func judge(ctx context.Context, node *Node, service string, q question, required bool, err error) (string, error) {
	if err == nil {
		return "", nil
	}
	if notConfigured(err) {
		if required {
			return "", &ServiceMissingError{Service: service, Err: err}
		}
		return "not configured on this node", nil
	}
	if says, ok := q.answers[status.Code(err)]; ok {
		return fmt.Sprintf("%s was refused because %s, so the service answers", q.method, says), nil
	}
	switch code := status.Code(err); code {
	case codes.PermissionDenied:
		return q.method + " was refused for lack of permission, so the service answers", nil
	case codes.Unimplemented:
		return "", &ServiceMissingError{Service: service, Err: err}
	case codes.FailedPrecondition:
		if !required {
			return fmt.Sprintf("%s was refused in the node's present state (%s), so the service answers",
				q.method, status.Convert(err).Message()), nil
		}
	case codes.InvalidArgument:
		if q.sends != "" {
			return fmt.Sprintf("%s was sent %s and refused it, so the service answers", q.method, q.sends), nil
		}
	case codes.Unavailable:
		if !required && !carriesReason(node.Transport) {
			return "", unnamedUnavailable(ctx, node, q, err)
		}
	default:
	}
	return "", fmt.Errorf("%s: %w", q.method, err)
}

// unnamedUnavailable judges an Unavailable without a reason on a transport
// that cannot carry one. It may be a service the node does not host or one
// that is down, and the suite does not guess: the check is skipped, unless the
// node itself has stopped answering.
func unnamedUnavailable(ctx context.Context, node *Node, q question, err error) error {
	if _, aliveErr := checkNodeAnswers(ctx, node); aliveErr != nil {
		return fmt.Errorf("%s: %w", q.method, aliveErr)
	}
	return Skip(fmt.Sprintf("%s answered %q, and %s does not carry whether the service is not configured or down; ask on grpc, unix or rest",
		q.method, status.Convert(err).Message(), node.Transport))
}

// carriesReason reports whether the SDK hands on the typed reason of an error
// on this transport.
func carriesReason(transport string) bool {
	return transport != platform.ProtocolQUIC.String() && transport != platform.ProtocolMCP.String()
}

// notConfigured reports whether err is a node saying, by the code Unavailable
// and the typed reason of the contract, that it does not host the service.
func notConfigured(err error) bool {
	if status.Code(err) != codes.Unavailable {
		return false
	}
	for _, detail := range status.Convert(err).Details() {
		info, ok := detail.(*errdetails.ErrorInfo)
		if ok && info.GetReason() == reasonServiceNotConfigured && info.GetDomain() == errorInfoDomain {
			return true
		}
	}
	return false
}
