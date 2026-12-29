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

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// question is the one read with which the suite asks a service whether it is
// there.
type question struct {
	// method is the name of the RPC in the contract.
	method string

	// ask sends it.
	ask func(ctx context.Context, client platform.Client) error

	// sends names the empty argument of a service that has no read without
	// arguments. The service refuses it as invalid, and that is its answer.
	sends string

	// answers names the refusals, by status code, with which the service
	// answers this question on a node where all is well, and what each one
	// says. Only the service itself gives them: a method or a route the node
	// does not have is Unimplemented on every transport.
	answers map[codes.Code]string

	// transports lists the transports that carry the RPC. Empty means all.
	transports []string

	// noRESTRoute says that a node serves the RPC, but not over REST: the web
	// service alone has its route. It is set for the services of which this is
	// known. Any other route that a node lacks fails the check.
	noRESTRoute bool

	// unaskable says why the SDK cannot ask the service at all.
	unaskable string
}

// notAsked returns why the service is not asked on the transport, or "".
func (q question) notAsked(service, transport string) string {
	if q.unaskable != "" {
		return q.unaskable
	}
	if q.noRESTRoute && transport == platform.ProtocolREST.String() {
		return fmt.Sprintf("a node does not serve %s of %s over %s; ask on %s",
			q.method, service, transport, strings.Join(grpcOnly, ", "))
	}
	if len(q.transports) == 0 || slices.Contains(q.transports, transport) {
		return ""
	}
	return fmt.Sprintf("the SDK does not carry %s of %s over %s; ask on %s",
		q.method, service, transport, strings.Join(q.transports, ", "))
}

// read returns the ask function that calls one RPC with an empty request.
func read[C, Req, Resp any](
	service func(platform.Client) C,
	rpc func(C, context.Context, *Req, ...grpc.CallOption) (*Resp, error),
) func(context.Context, platform.Client) error {
	return func(ctx context.Context, client platform.Client) error {
		_, err := rpc(service(client), ctx, new(Req))
		return err
	}
}

var (
	grpcOnly = []string{platform.ProtocolGRPC.String(), platform.ProtocolUnix.String()}
	grpcREST = append(slices.Clone(grpcOnly), platform.ProtocolREST.String())
	notQUIC  = append(slices.Clone(grpcREST), platform.ProtocolMCP.String())
)

// questions has one entry for each service of the contract. Every RPC in it is
// a read: it changes nothing on the node and mints nothing.
var questions = map[string]question{
	"AttestationService": {
		method: "ListManifests",
		ask:    read(platform.Client.Attestation, platformv1.AttestationServiceClient.ListManifests),
	},
	"BMCService": {
		method: "PowerStatus",
		ask:    read(platform.Client.BMC, platformv1.BMCServiceClient.PowerStatus),
		sends:  "no profile",
	},
	"BarrierService": {
		method:     "GetStatus",
		ask:        read(platform.Client.Barrier, platformv1.BarrierServiceClient.GetStatus),
		transports: grpcOnly,
	},
	"CAService": {
		method: "GetCAInfo",
		ask:    read(platform.Client.CA, platformv1.CAServiceClient.GetCAInfo),
	},
	"CacheService": {
		method: "GetConfig",
		ask:    read(platform.Client.Cache, platformv1.CacheServiceClient.GetConfig),
	},
	"CeremonyService": {
		method: "Status",
		ask:    read(platform.Client.Ceremony, platformv1.CeremonyServiceClient.Status),
	},
	"ClusterService": {
		method: "GetStatus",
		ask:    read(platform.Client.Cluster, platformv1.ClusterServiceClient.GetStatus),
	},
	"ComputeService": {
		method: "ListVMs",
		ask:    read(platform.Client.Compute, platformv1.ComputeServiceClient.ListVMs),
	},
	"ConfigDeliveryService": {
		method: "ListSessions",
		ask:    read(platform.Client.ConfigDelivery, platformv1.ConfigDeliveryServiceClient.ListSessions),
	},
	"DNSService": {
		method: "ListZones",
		ask:    read(platform.Client.DNS, platformv1.DNSServiceClient.ListZones),
	},
	"DeviceService": {
		method: "ListDevices",
		ask:    read(platform.Client.Device, platformv1.DeviceServiceClient.ListDevices),
	},
	"EABService": {
		method:      "ListCredentials",
		ask:         read(platform.Client.EAB, platformv1.EABServiceClient.ListCredentials),
		noRESTRoute: true,
	},
	"FIDO2Service": {
		method: "ListDevices",
		ask:    read(platform.Client.FIDO2, platformv1.FIDO2ServiceClient.ListDevices),
	},
	"GatewayService": {
		method:      "GetGatewayStatus",
		ask:         read(platform.Client.Gateway, platformv1.GatewayServiceClient.GetGatewayStatus),
		noRESTRoute: true,
	},
	"IDevIDService": {
		method:      "GetIDevIDInfo",
		ask:         read(platform.Client.IDevID, platformv1.IDevIDServiceClient.GetIDevIDInfo),
		answers:     map[codes.Code]string{codes.NotFound: "the node has no IDevID"},
		transports:  grpcREST,
		noRESTRoute: true,
	},
	"InvitationService": {
		method:      "ListInvitations",
		ask:         read(platform.Client.Invitation, platformv1.InvitationServiceClient.ListInvitations),
		answers:     map[codes.Code]string{codes.InvalidArgument: "the question names no tenant"},
		noRESTRoute: true,
	},
	"KeyManagementService": {
		method: "ListKeys",
		ask:    read(platform.Client.KMS, platformv1.KeyManagementServiceClient.ListKeys),
	},
	"LUKSService": {
		method: "Status",
		ask:    read(platform.Client.LUKS, platformv1.LUKSServiceClient.Status),
		sends:  "no device",
	},
	"MessagingService": {
		method: "GetStats",
		ask:    read(platform.Client.Messaging, platformv1.MessagingServiceClient.GetStats),
	},
	"NTPService": {
		method: "GetStatus",
		ask:    read(platform.Client.NTP, platformv1.NTPServiceClient.GetStatus),
	},
	"ObjectStorageService": {
		method: "ListObjects",
		ask:    read(platform.Client.ObjectStorage, platformv1.ObjectStorageServiceClient.ListObjects),
	},
	"OverlayService": {
		method:      "GetOverlayStatus",
		ask:         read(platform.Client.Overlay, platformv1.OverlayServiceClient.GetOverlayStatus),
		noRESTRoute: true,
	},
	"PIVService": {
		method: "ListDevices",
		ask:    read(platform.Client.PIV, platformv1.PIVServiceClient.ListDevices),
	},
	"PXEService": {
		method: "GetStatus",
		ask:    read(platform.Client.PXE, platformv1.PXEServiceClient.GetStatus),
	},
	"PlatformDaemon": {
		method: "GetVersion",
		ask:    read(platform.Client.Daemon, platformv1.PlatformDaemonClient.GetVersion),
	},
	"PlatformIAMService": {
		method: "ListTenants",
		ask:    read(platform.Client.IAM, platformv1.PlatformIAMServiceClient.ListTenants),
	},
	"ProvisioningGateway": {
		unaskable: "the SDK has no client for ProvisioningGateway: machines that boot from the network use it, not operators",
	},
	"ProxyService": {
		method: "GetProxyStatus",
		ask:    read(platform.Client.Proxy, platformv1.ProxyServiceClient.GetProxyStatus),
	},
	"RegistryService": {
		method:     "Status",
		ask:        read(platform.Client.Registry, platformv1.RegistryServiceClient.Status),
		transports: notQUIC,
	},
	"SDNService": {
		method: "ListBridges",
		ask:    read(platform.Client.SDN, platformv1.SDNServiceClient.ListBridges),
	},
	"SchedulerService": {
		method: "GetStatus",
		ask:    read(platform.Client.Scheduler, platformv1.SchedulerServiceClient.GetStatus),
	},
	"SwitchService": {
		method: "ListPorts",
		ask:    read(platform.Client.Switch, platformv1.SwitchServiceClient.ListPorts),
		sends:  "no switch name",
	},
	"TPMService": {
		method: "GetCapabilities",
		ask:    read(platform.Client.TPM, platformv1.TPMServiceClient.GetCapabilities),
	},
	"TenantService": {
		method: "ListTenants",
		ask:    read(platform.Client.Tenant, platformv1.TenantServiceClient.ListTenants),
	},
	"VPNService": {
		method: "GetStatus",
		ask:    read(platform.Client.VPN, platformv1.VPNServiceClient.GetStatus),
	},
	"VTPMService": {
		method:     "ListTemplates",
		ask:        read(platform.Client.VTPM, platformv1.VTPMServiceClient.ListTemplates),
		transports: grpcREST,
	},
}
