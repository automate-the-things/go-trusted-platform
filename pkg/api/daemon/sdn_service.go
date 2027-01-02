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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netlink"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// SDNService implements privileged SDN operations for the daemon
type SDNService struct {
	platformv1.UnimplementedSDNServiceServer

	ovsClient ovs.ClientInterface
	// systemTenantID is the only tenant whose callers may write host port
	// state (WithSDNSystemTenant).
	systemTenantID string
	netlinkManager tapDevices
	zoneSvc        gateway.ZoneService
	mu             sync.RWMutex
	// policyMu is held for the whole of ApplyPolicy and DeletePolicy, from
	// the snapshot of the prior record to the record write, so a policy's
	// flows and its record change together; DeleteFlow holds it across its
	// policy-ownership check and its delete. It is taken before mu, never
	// while holding it.
	policyMu sync.Mutex

	// Track created resources for cleanup
	bridges map[string]*bridgeResource
	ports   map[string]*portResource
	taps    map[string]*tapResource
	// tapCleanups are the TAP devices to delete whose port is gone, or may
	// be, by device name.
	tapCleanups map[string]tapCleanup
	vlans       map[string]*vlanResource
	policies    map[string]*policyResource

	// policyStorePath is the file the policy records persist to
	// (WithSDNPolicyStore), so a restarted daemon still owns the flows
	// they installed; empty keeps them in memory only.
	policyStorePath string

	// policyStoreMu orders the store writes and guards policyStoreErr; it
	// is never taken with mu held, so a slow disk stalls no SDN read.
	policyStoreMu sync.Mutex
	// policyStoreErr is the last store write's failure, nil once a write
	// succeeds: while set, the store on disk is behind the records.
	policyStoreErr error

	// topologySource is what GetNetworkTopology reads beside the switch;
	// mu guards it.
	topologySource topologySource
}

type bridgeResource struct {
	id         string
	name       string
	bridgeType platformv1.BridgeType
	mtu        uint32
	createdAt  time.Time
}

// tapDevices is what the service does to TAP devices; *netlink.Manager does it.
type tapDevices interface {
	CreateTAPWithIndex(config *netlink.TAPConfig) (int, error)
	GetTAP(name string) (*netlink.TAPInfo, error)
	SetTAPUp(name string) error
	DeleteTAPByIndex(name string, index int) error
}

type portResource struct {
	id        string
	name      string
	bridgeID  string
	portType  platformv1.PortType
	createdAt time.Time
}

type tapResource struct {
	name      string
	createdAt time.Time
}

type vlanResource struct {
	id        string
	vlanID    uint32
	bridgeID  string
	name      string
	ports     []string
	createdAt time.Time
}

type policyResource struct {
	id          string
	name        string
	description string
	policyType  string
	priority    int32
	enabled     bool
	status      string
	rules       []*platformv1.PolicyRule
	targets     []*platformv1.PolicyTarget
	// bridgeNames are the bridges the targets resolved to when the policy
	// was applied: its flows were installed there, so withdrawal and
	// rollback use them rather than resolving the targets again.
	bridgeNames []string
	schedule    *platformv1.PolicySchedule
	hitCount    uint64
	byteCount   uint64
	createdAt   time.Time
	updatedAt   time.Time
	// flowIDs tracks OpenFlow rules installed for this policy
	flowIDs []string
	// pendingFlows are flows that may still be on the switch beyond what
	// the record's enabled rules install: an old or attempted flow whose
	// removal failed. Withdrawal and conflict checks include them until a
	// removal is confirmed.
	pendingFlows []policyFlow
}

// SDNServiceOption is a functional option for configuring the SDNService
type SDNServiceOption func(*SDNService)

// WithOVSClient sets a custom OVS client (useful for testing with mocks)
func WithOVSClient(client ovs.ClientInterface) SDNServiceOption {
	return func(s *SDNService) {
		s.ovsClient = client
	}
}

// unoccupiedBridgeDeleter is the OVS client's one-step delete of a bridge
// that carries no port but its own internal one (ovs.Client implements it).
type unoccupiedBridgeDeleter interface {
	DeleteBridgeIfUnoccupied(ctx context.Context, name string) error
}

// WithSDNSystemTenant names the system tenant. Host port writes
// (SetPortState) are refused to any authenticated caller outside it: the
// switch's ports carry no tenant owner, so a tenant administrator must not
// reach host uplinks or another tenant's ports.
func WithSDNSystemTenant(tenantID string) SDNServiceOption {
	return func(s *SDNService) {
		s.systemTenantID = tenantID
	}
}

// ErrSDNPolicyStore marks a NewSDNService failure to read, check or
// reconcile the policy store (WithSDNPolicyStore). The daemon refuses to
// start on it rather than serve the zone-only stub: the stub would leave
// the stored policies' flows on the switch with nothing to manage them.
var ErrSDNPolicyStore = errors.New("SDN policy store unusable")

// WithSDNPolicyStore persists the policy records to the file at path and
// restores them when the service is created. OVS keeps a policy's flows
// when the daemon restarts; the restored record is what lets the restarted
// daemon reapply, update and delete them as the policy's own, while a flow
// no record holds stays refused (#2461).
func WithSDNPolicyStore(path string) SDNServiceOption {
	return func(s *SDNService) {
		s.policyStorePath = path
	}
}

// requireSystemTenantCaller refuses an authenticated caller outside the
// system tenant. A caller with no bound identity is admitted only with the
// Unix peer credentials of the local operator (the in-process CLI and the
// local socket carry them, see admitUnboundCaller).
//
// scope is the permission of the request, like "sdn:delete". A QUIC token
// whose validator names no principal is bound by the tenant that the IAM PEP
// allowed this very scope in; a decision for another scope says nothing here.
func (s *SDNService) requireSystemTenantCaller(ctx context.Context, scope string) error {
	if _, isToken, known := tokenCaller(ctx); isToken && !known {
		decided, ok := quic.PEPTenantForScope(ctx, scope)
		if ok && tenant.IsSystemTenant(s.systemTenantID, decided) {
			return nil
		}
		return status.Error(codes.PermissionDenied,
			"host ports are managed by the system tenant only")
	}
	caller, bound := callerTenant(ctx)
	if !bound {
		return admitUnboundCaller(ctx)
	}
	if tenant.IsSystemTenant(s.systemTenantID, caller) {
		return nil
	}
	return status.Error(codes.PermissionDenied,
		"host ports are managed by the system tenant only")
}

// newZoneOnlySDNService returns the service of a node without a switch: the
// zone RPCs work and a host port RPC answers Unavailable. It knows the system
// tenant, so a caller outside it is refused as on a node with a switch.
func newZoneOnlySDNService(systemTenantID string) *SDNService {
	return &SDNService{systemTenantID: systemTenantID}
}

// NewSDNService creates a new SDN service
func NewSDNService(ovsSocketPath string, opts ...SDNServiceOption) (*SDNService, error) {
	svc := &SDNService{
		netlinkManager: netlink.NewManager(),
		bridges:        make(map[string]*bridgeResource),
		ports:          make(map[string]*portResource),
		taps:           make(map[string]*tapResource),
		vlans:          make(map[string]*vlanResource),
		policies:       make(map[string]*policyResource),
	}

	// Apply options first (may set ovsClient)
	for _, opt := range opts {
		opt(svc)
	}

	// Restore the policy records a previous run stored: OVS keeps their
	// flows across a daemon restart, and only a record proves the policy
	// owns them (#2461). An unreadable store fails the service closed.
	if err := svc.loadPolicyStore(); err != nil {
		return nil, &WrappedError{Msg: "failed to restore SDN policy records", Err: fmt.Errorf("%w: %w", ErrSDNPolicyStore, err)}
	}

	// Create OVS client if not provided via options
	if svc.ovsClient == nil {
		ovsClient, err := ovs.NewClient(ovsSocketPath)
		if err != nil {
			return nil, &WrappedError{Msg: "failed to create OVS client", Err: err}
		}
		svc.ovsClient = ovsClient
	}

	// A host reboot or an ovs-vswitchd restart drops the flows while the
	// bridges come back: a restored record claims active only while the
	// switch still holds every flow its enabled rules install.
	if err := svc.reconcileRestoredPolicies(context.Background()); err != nil {
		return nil, &WrappedError{Msg: "failed to restore SDN policy records", Err: fmt.Errorf("%w: %w", ErrSDNPolicyStore, err)}
	}

	return svc, nil
}

// OVSClient returns the OVS client for testing purposes
func (s *SDNService) OVSClient() ovs.ClientInterface {
	return s.ovsClient
}

// Connect establishes connection to OVS.
// Returns ErrOVSNotConfigured when no OVS client has been wired in
// (zone-only stub mode).
func (s *SDNService) Connect(ctx context.Context) error {
	s.mu.RLock()
	client := s.ovsClient
	s.mu.RUnlock()

	if client == nil {
		return ErrOVSNotConfigured{}
	}
	if err := client.Connect(ctx); err != nil {
		return &WrappedError{Msg: "failed to connect to OVS", Err: err}
	}

	return nil
}

// Disconnect closes connection to OVS.
// Returns ErrOVSNotConfigured when no OVS client has been wired in
// (zone-only stub mode).
func (s *SDNService) Disconnect() error {
	s.mu.RLock()
	client := s.ovsClient
	s.mu.RUnlock()

	if client == nil {
		return ErrOVSNotConfigured{}
	}
	return client.Disconnect()
}

// CreateBridge creates an OVS bridge (requires root)
func (s *SDNService) CreateBridge(ctx context.Context, req *platformv1.CreateBridgeRequest) (*platformv1.CreateBridgeResponse, error) {
	if req.GetConfig() == nil {
		return nil, status.Error(codes.InvalidArgument, "config is required")
	}

	config := req.GetConfig()
	if config.GetName() == "" {
		return nil, status.Error(codes.InvalidArgument, "bridge name is required")
	}

	// Check if bridge already exists under read lock
	s.mu.RLock()
	_, exists := s.bridges[config.GetName()]
	s.mu.RUnlock()

	if exists {
		return nil, status.Error(codes.AlreadyExists, "bridge already exists")
	}

	client := s.getOVSClient()

	// Create the bridge with its fail mode in one OVS transaction, without
	// holding the lock: setting the fail mode afterwards costs a second
	// ovs-vswitchd reconfiguration and leaves a "secure" bridge running as a
	// standalone learning switch in between.
	opts := &ovs.BridgeOptions{FailMode: config.GetOptions()["fail_mode"]}
	ovsBridge, err := client.CreateBridgeWithOptions(ctx, config.GetName(), opts)
	if err != nil {
		var invalidFailMode *ovs.ErrInvalidFailMode
		if errors.As(err, &invalidFailMode) {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		return nil, status.Error(codes.Internal, fmt.Sprintf("failed to create bridge: %v", err))
	}

	// Track the bridge under write lock
	s.mu.Lock()
	s.bridges[config.GetName()] = &bridgeResource{
		id:         ovsBridge.UUID,
		name:       config.GetName(),
		bridgeType: config.GetType(),
		createdAt:  time.Now(),
		mtu:        config.GetMtu(),
	}
	s.mu.Unlock()

	// Convert OVS bridge to proto bridge
	bridge := s.ovsBridgeToPb(ovsBridge)

	return &platformv1.CreateBridgeResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "bridge created successfully",
		},
		Bridge: bridge,
	}, nil
}

// DeleteBridge deletes an OVS bridge (requires root)
func (s *SDNService) DeleteBridge(ctx context.Context, req *platformv1.DeleteBridgeRequest) (*platformv1.DeleteBridgeResponse, error) {
	if req.GetId() == "" {
		return nil, status.Error(codes.InvalidArgument, "bridge id or name is required")
	}

	bridgeName, found := s.findBridgeName(req.GetId())
	if !found {
		return nil, status.Error(codes.NotFound, "bridge not found")
	}

	client := s.getOVSClient()
	if client == nil {
		return nil, errOVSUnavailable
	}

	// An occupied bridge is deleted only with force (docs/sdn/cli-usage.md):
	// deleting it would disconnect the workloads on its ports. The bridge's
	// own internal port, named after it, does not count.
	// The OVS client makes the check and the delete one transaction (a wait
	// on the bridge's port set) and counts an unreadable port as attached,
	// so neither a port attached after the check nor a failed port read
	// lets the delete through. A client without that step is checked here.
	var deleteErr error
	if guarded, ok := client.(unoccupiedBridgeDeleter); ok && !req.GetForce() {
		deleteErr = guarded.DeleteBridgeIfUnoccupied(ctx, bridgeName)
		if errors.Is(deleteErr, ovs.ErrBridgeOccupied) {
			return nil, status.Errorf(codes.FailedPrecondition, "bridge %s: %v: delete its ports first or delete with force", bridgeName, deleteErr)
		}
	} else {
		if !req.GetForce() {
			ports, err := client.ListPorts(ctx, bridgeName)
			if err != nil {
				return nil, ovsCallError("failed to list the bridge's ports", err)
			}
			for _, p := range ports {
				if p != nil && p.Name != bridgeName {
					return nil, status.Errorf(codes.FailedPrecondition, "bridge %s still has port %s attached: delete its ports first or delete with force", bridgeName, p.Name)
				}
			}
		}
		// Delete the bridge via OVS without holding the lock
		deleteErr = client.DeleteBridge(ctx, bridgeName)
	}
	if err := deleteErr; err != nil {
		return nil, status.Error(codes.Internal, fmt.Sprintf("failed to delete bridge: %v", err))
	}

	// Remove from tracking under write lock
	s.mu.Lock()
	delete(s.bridges, bridgeName)
	s.mu.Unlock()

	return &platformv1.DeleteBridgeResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "bridge deleted successfully",
		},
	}, nil
}

// GetBridge retrieves bridge information
func (s *SDNService) GetBridge(ctx context.Context, req *platformv1.GetBridgeRequest) (*platformv1.GetBridgeResponse, error) {
	if req.GetId() == "" {
		return nil, status.Error(codes.InvalidArgument, "bridge id or name is required")
	}

	bridgeName, found := s.findBridgeName(req.GetId())
	if !found {
		return nil, status.Error(codes.NotFound, "bridge not found")
	}

	client := s.getOVSClient()

	// Get bridge from OVS without holding the lock
	ovsBridge, err := client.GetBridge(ctx, bridgeName)
	if err != nil {
		return nil, status.Error(codes.Internal, fmt.Sprintf("failed to get bridge: %v", err))
	}

	return &platformv1.GetBridgeResponse{
		Bridge: s.ovsBridgeToPb(ovsBridge),
	}, nil
}

// ListBridges lists all bridges
func (s *SDNService) ListBridges(ctx context.Context, req *platformv1.ListBridgesRequest) (*platformv1.ListBridgesResponse, error) {
	client := s.getOVSClient()
	if client == nil {
		return nil, errOVSUnavailable
	}

	// List bridges from OVS without holding the lock
	ovsBridges, err := client.ListBridges(ctx)
	if err != nil {
		return nil, ovsCallError("failed to list bridges", err)
	}

	bridges := make([]*platformv1.Bridge, 0, len(ovsBridges))
	for _, ovsBridge := range ovsBridges {
		bridges = append(bridges, s.ovsBridgeToPb(ovsBridge))
	}

	return &platformv1.ListBridgesResponse{
		Bridges: bridges,
	}, nil
}

// portInterfaceTypes maps a requested port type to the Open vSwitch Interface
// type that implements it. Every other type is "" (system): an existing kernel
// device of the port's name, which for PORT_TYPE_TAP AddPort creates first.
var portInterfaceTypes = map[platformv1.PortType]string{
	platformv1.PortType_PORT_TYPE_INTERNAL: "internal",
	platformv1.PortType_PORT_TYPE_VXLAN:    "vxlan",
	platformv1.PortType_PORT_TYPE_GRE:      "gre",
}

// AddPort adds a port to a bridge (requires root)
func (s *SDNService) AddPort(ctx context.Context, req *platformv1.AddPortRequest) (*platformv1.AddPortResponse, error) {
	if req.GetBridgeId() == "" {
		return nil, status.Error(codes.InvalidArgument, "bridge_id is required")
	}
	if req.GetConfig() == nil {
		return nil, status.Error(codes.InvalidArgument, "config is required")
	}

	config := req.GetConfig()
	if config.GetName() == "" {
		return nil, status.Error(codes.InvalidArgument, "port name is required")
	}

	bridgeName, found := s.findBridgeName(req.GetBridgeId())
	if !found {
		return nil, status.Error(codes.NotFound, "bridge not found")
	}

	client := s.getOVSClient()

	// Create TAP device if port type is TAP (netlink ops are independent of
	// OVS lock). The switch keeps which device is this port's, so a delete
	// after a restart removes the device too.
	var externalIDs map[string]string
	if config.GetType() == platformv1.PortType_PORT_TYPE_TAP {
		index, err := s.createPortTAP(config)
		if err != nil {
			return nil, status.Error(codes.Internal, fmt.Sprintf("failed to create TAP device: %v", err))
		}
		externalIDs = map[string]string{tapIfindexKey: strconv.Itoa(index)}
	}

	// Add port to bridge via OVS without holding the lock, its interface
	// typed and its TAP device named in the same transaction
	ovsPort, err := client.AddPortWithType(ctx, bridgeName, config.GetName(), portInterfaceTypes[config.GetType()], externalIDs)
	if err != nil {
		if externalIDs != nil {
			err = errors.Join(err, s.rollbackTAPPort(ctx, client, tapCleanup{
				bridgeName: bridgeName,
				bridgeID:   req.GetBridgeId(),
				port:       &ovs.Port{Name: config.GetName(), ExternalIDs: externalIDs},
			}))
		}
		return nil, ovsCallError("failed to add port", err)
	}

	// Set VLAN if specified (best-effort, no lock needed for OVS call)
	if config.GetVlan() > 0 {
		_ = client.SetPortVLAN(ctx, config.GetName(), int64(config.GetVlan()))
	}

	// Track the port under write lock
	s.mu.Lock()
	s.ports[config.GetName()] = &portResource{
		id:        ovsPort.UUID,
		name:      config.GetName(),
		bridgeID:  req.GetBridgeId(),
		portType:  config.GetType(),
		createdAt: time.Now(),
	}
	s.mu.Unlock()

	portStatus, err := s.portStatus(ctx, client, ovsPort.Name)
	if err != nil {
		return nil, err
	}
	port := s.ovsPortToPb(ovsPort, req.GetBridgeId(), portStatus)

	return &platformv1.AddPortResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "port added successfully",
		},
		Port: port,
	}, nil
}

// DeletePort removes a port from a bridge (requires root)
func (s *SDNService) DeletePort(ctx context.Context, req *platformv1.DeletePortRequest) (*platformv1.DeletePortResponse, error) {
	if req.GetBridgeId() == "" {
		return nil, status.Error(codes.InvalidArgument, "bridge_id is required")
	}
	if req.GetPortId() == "" {
		return nil, status.Error(codes.InvalidArgument, "port_id is required")
	}

	// Ownership before OVS: no port is looked up for a tenant caller.
	if err := s.requireSystemTenantCaller(ctx, "sdn:delete"); err != nil {
		return nil, err
	}

	client := s.getOVSClient()
	if client == nil {
		return nil, errOVSUnavailable
	}
	deleted := &platformv1.DeletePortResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "port deleted successfully",
		},
	}
	// absent answers for a port that is not there. An earlier call may have
	// removed it and not its TAP device: this one finishes that delete.
	absent := func(bridgeName string, notFound error) (*platformv1.DeletePortResponse, error) {
		name, pending, err := s.pendingTAPCleanup(ctx, client, bridgeName, req)
		if err != nil {
			return nil, ovsCallError("failed to look for a TAP device the port left", err)
		}
		if !pending {
			return nil, notFound
		}
		if err := s.finishTAPCleanup(ctx, client, name); err != nil {
			return nil, ovsCallError("the port was deleted, but its TAP device was not", err)
		}
		return deleted, nil
	}

	bridgeName, found, err := s.lookupBridgeName(ctx, req.GetBridgeId())
	if err != nil {
		return nil, ovsCallError("failed to look up the bridge", err)
	}
	if !found {
		return absent(req.GetBridgeId(), status.Error(codes.NotFound, "bridge not found"))
	}

	// The live bridge decides, as it does for GetPort: a port this process
	// did not add is found too.
	port, err := s.resolvePort(ctx, bridgeName, req.GetPortId())
	if status.Code(err) == codes.NotFound {
		return absent(bridgeName, err)
	}
	if err != nil {
		return nil, err
	}
	if port == nil {
		return absent(bridgeName, status.Error(codes.NotFound, "port not found"))
	}
	if port.Name == bridgeName {
		return nil, status.Error(codes.FailedPrecondition,
			"the port is the bridge's own interface: it is deleted with the bridge")
	}

	// The device's index goes with the port, so it is recorded first: whatever
	// ends this call or this process, the next delete finishes it.
	cleanup := tapCleanup{bridgeName: bridgeName, bridgeID: req.GetBridgeId(), port: port}
	_, owned := port.ExternalIDs[tapIfindexKey]
	if owned {
		if err := storeTAPCleanup(ctx, client, &cleanup); err != nil {
			return nil, ovsCallError("the port was not deleted: failed to record its TAP device", err)
		}
	}

	// The port that was found is deleted, not one re-created under its name.
	// A port that is not on the bridge has no side effect: it, and its TAP
	// device, may be in use on another one. The record stays, and deletes
	// the device only when no port has it.
	err = client.DeletePortByUUID(ctx, bridgeName, port.UUID)
	if errors.Is(err, ovs.ErrPortNotFound) {
		return nil, status.Error(codes.NotFound, "port not found")
	}
	if errors.Is(err, ovs.ErrBridgeNotFound) {
		return nil, status.Error(codes.NotFound, "bridge not found")
	}
	// The port is gone, or may be when the switch did not answer.
	if owned {
		s.keepTAPCleanup(cleanup)
	}
	if err != nil {
		return nil, ovsCallError("failed to delete port", err)
	}
	s.untrackPort(port)

	if err := s.finishTAPCleanup(ctx, client, port.Name); err != nil {
		return nil, ovsCallError("the port was deleted, but its TAP device was not", err)
	}
	return deleted, nil
}

// GetPort retrieves port information
func (s *SDNService) GetPort(ctx context.Context, req *platformv1.GetPortRequest) (*platformv1.GetPortResponse, error) {
	if req.GetBridgeId() == "" {
		return nil, status.Error(codes.InvalidArgument, "bridge_id is required")
	}
	if req.GetPortId() == "" {
		return nil, status.Error(codes.InvalidArgument, "port_id is required")
	}

	portName, found, err := s.resolvePortName(ctx, req.GetBridgeId(), req.GetPortId())
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, status.Error(codes.NotFound, "port not found")
	}

	client := s.getOVSClient()

	// Get port from OVS without holding the lock
	ovsPort, err := client.GetPort(ctx, portName)
	if err != nil {
		return nil, status.Error(codes.Internal, fmt.Sprintf("failed to get port: %v", err))
	}

	portStatus, err := s.portStatus(ctx, client, ovsPort.Name)
	if err != nil {
		return nil, err
	}

	return &platformv1.GetPortResponse{
		Port: s.ovsPortToPb(ovsPort, req.GetBridgeId(), portStatus),
	}, nil
}

// ListPorts lists ports on a bridge
func (s *SDNService) ListPorts(ctx context.Context, req *platformv1.ListPortsRequest) (*platformv1.ListPortsResponse, error) {
	if req.GetBridgeId() == "" {
		return nil, status.Error(codes.InvalidArgument, "bridge_id is required")
	}

	bridgeName, found := s.findBridgeName(req.GetBridgeId())
	if !found {
		return nil, status.Error(codes.NotFound, "bridge not found")
	}

	client := s.getOVSClient()

	// List ports from OVS without holding the lock
	ovsPorts, err := client.ListPorts(ctx, bridgeName)
	if err != nil {
		return nil, status.Error(codes.Internal, fmt.Sprintf("failed to list ports: %v", err))
	}

	ports := make([]*platformv1.Port, 0, len(ovsPorts))
	for _, ovsPort := range ovsPorts {
		portStatus, err := s.portStatus(ctx, client, ovsPort.Name)
		if err != nil {
			return nil, err
		}
		ports = append(ports, s.ovsPortToPb(ovsPort, req.GetBridgeId(), portStatus))
	}

	return &platformv1.ListPortsResponse{
		Ports: ports,
	}, nil
}

// AddFlow adds an OpenFlow rule (requires root for OVS control)
func (s *SDNService) AddFlow(ctx context.Context, req *platformv1.AddFlowRequest) (*platformv1.AddFlowResponse, error) {
	if req.GetConfig() == nil {
		return nil, status.Error(codes.InvalidArgument, "config is required")
	}

	config := req.GetConfig()
	if config.GetBridgeId() == "" {
		return nil, status.Error(codes.InvalidArgument, "bridge_id is required")
	}

	bridgeName, found := s.findBridgeName(config.GetBridgeId())
	if !found {
		return nil, status.Error(codes.NotFound, "bridge not found")
	}

	client := s.getOVSClient()

	// Convert proto flow config to OVS flow mod. The flow's cookie is its
	// identity: the ID returned below is the cookie, so DeleteFlow removes
	// exactly this flow and ListFlows reports the same ID.
	flowMod, err := s.pbToOvsFlowMod(config)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	cookie, err := ovs.NewAPIFlowCookie()
	if err != nil {
		return nil, status.Error(codes.Internal, fmt.Sprintf("failed to allocate a flow cookie: %v", err))
	}
	flowMod.Cookie = fmt.Sprintf("0x%x", cookie)

	// Add flow via OVS without holding the lock
	if err := client.AddFlow(ctx, bridgeName, flowMod); err != nil {
		return nil, status.Error(codes.Internal, fmt.Sprintf("failed to add flow: %v", err))
	}

	flow := &platformv1.Flow{
		Id:        ovs.FlowID(cookie),
		Config:    config,
		CreatedAt: timestamppb.New(time.Now()),
	}

	return &platformv1.AddFlowResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "flow added successfully",
		},
		Flow: flow,
	}, nil
}

// DeleteFlow deletes an OpenFlow rule (requires root) by its ID, the flow's
// cookie. A flow a policy installed is refused with FailedPrecondition: remove it with DeletePolicy.
func (s *SDNService) DeleteFlow(ctx context.Context, req *platformv1.DeleteFlowRequest) (*platformv1.DeleteFlowResponse, error) {
	if req.GetBridgeId() == "" {
		return nil, status.Error(codes.InvalidArgument, "bridge_id is required")
	}
	if req.GetFlowId() == "" {
		return nil, status.Error(codes.InvalidArgument, "flow_id is required")
	}

	bridgeName, found := s.findBridgeName(req.GetBridgeId())
	if !found {
		return nil, status.Error(codes.NotFound, "bridge not found")
	}

	// The ID is the flow's cookie (AddFlow, ListFlows). It used to be
	// handed to OVS as a match string, which the encoder skipped term by
	// term until the match was empty, and an empty-match delete across
	// every table removed every flow on the bridge (#614).
	cookie, err := ovs.ParseFlowID(req.GetFlowId())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}

	// A policy's flows are its own: deleting one would strip a rule while
	// the policy stays recorded active (#1955). The policy is the unit;
	// only DeletePolicy removes its flows. policyMu is held across the
	// ownership check and the delete, so a DeleteFlow cannot slip between
	// an ApplyPolicy's installs and the publication of its record.
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	if policyID, owned := s.policyOwningCookie(bridgeName, cookie); owned {
		return nil, status.Errorf(codes.FailedPrecondition,
			"flow %s belongs to policy %s: remove it with DeletePolicy", req.GetFlowId(), policyID)
	}

	client := s.getOVSClient()

	// Delete flow via OVS without holding the lock
	if err := client.DeleteFlowsByCookie(ctx, bridgeName, cookie, ^uint64(0)); err != nil {
		return nil, status.Error(codes.Internal, fmt.Sprintf("failed to delete flow: %v", err))
	}

	return &platformv1.DeleteFlowResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "flow deleted successfully",
		},
	}, nil
}

// policyOwningCookie reports the policy whose flows on bridgeName carry
// cookie, if any.
func (s *SDNService) policyOwningCookie(bridgeName string, cookie uint64) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for id, p := range s.policies {
		for _, flow := range s.recordFlows(*p) {
			if flow.bridge != bridgeName {
				continue
			}
			if c, err := strconv.ParseUint(strings.TrimPrefix(flow.mod.Cookie, "0x"), 16, 64); err == nil && c == cookie {
				return id, true
			}
		}
	}
	return "", false
}

// policyOwningBridge returns the ID of a recorded policy with a flow on
// bridgeName. The caller holds policyMu so no apply publishes meanwhile.
// ListFlows lists flows on a bridge
func (s *SDNService) ListFlows(ctx context.Context, req *platformv1.ListFlowsRequest) (*platformv1.ListFlowsResponse, error) {
	if req.GetBridgeId() == "" {
		return nil, status.Error(codes.InvalidArgument, "bridge_id is required")
	}

	bridgeName, found := s.findBridgeName(req.GetBridgeId())
	if !found {
		return nil, status.Error(codes.NotFound, "bridge not found")
	}

	client := s.getOVSClient()

	// List flows from OVS without holding the lock
	ovsFlows, err := client.ListFlows(ctx, bridgeName)
	if err != nil {
		return nil, status.Error(codes.Internal, fmt.Sprintf("failed to list flows: %v", err))
	}

	flows := make([]*platformv1.Flow, 0, len(ovsFlows))
	for _, ovsFlow := range ovsFlows {
		flows = append(flows, s.ovsFlowToPb(ovsFlow, req.GetBridgeId()))
	}

	return &platformv1.ListFlowsResponse{
		Flows: flows,
	}, nil
}

// FlushFlows removes the flows of the request's table, or every flow on the
// bridge when no table is set, and reports how many it removed.
func (s *SDNService) FlushFlows(ctx context.Context, req *platformv1.FlushFlowsRequest) (*platformv1.FlushFlowsResponse, error) {
	if req.GetBridgeId() == "" {
		return nil, status.Error(codes.InvalidArgument, "bridge_id is required")
	}
	table, err := flowTableNumber(req.GetTable())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}

	bridgeName, found := s.findBridgeName(req.GetBridgeId())
	if !found {
		return nil, status.Error(codes.NotFound, "bridge not found")
	}

	// No flow can be in the drop table, and a delete that names its number
	// empties every table (OpenFlow 1.3 §7.2.2), so the switch is not asked.
	if req.GetTable() == platformv1.FlowTable_FLOW_TABLE_DROP {
		return flowsFlushed(0), nil
	}

	client := s.getOVSClient()

	// The count is of the flows listed before the delete.
	flows, err := client.ListFlows(ctx, bridgeName)
	if err != nil {
		return nil, status.Error(codes.Internal, fmt.Sprintf("failed to list flows: %v", err))
	}

	var deletedCount uint32
	if req.GetTable() == platformv1.FlowTable_FLOW_TABLE_UNSPECIFIED {
		deletedCount = uint32(len(flows))
		err = client.DeleteAllFlows(ctx, bridgeName)
	} else {
		deletedCount, err = flushFlowTable(ctx, client, bridgeName, table, flows)
	}
	if err != nil {
		return nil, status.Error(codes.Internal, fmt.Sprintf("failed to flush flows: %v", err))
	}
	return flowsFlushed(deletedCount), nil
}

// flowsFlushed is the answer of a flush that succeeded.
func flowsFlushed(count uint32) *platformv1.FlushFlowsResponse {
	return &platformv1.FlushFlowsResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "flows flushed successfully",
		},
		DeletedCount: count,
	}
}

// CreateVLAN creates a VLAN configuration
func (s *SDNService) CreateVLAN(ctx context.Context, req *platformv1.CreateVLANRequest) (*platformv1.CreateVLANResponse, error) {
	if req.GetConfig() == nil {
		return nil, status.Error(codes.InvalidArgument, "config is required")
	}

	config := req.GetConfig()
	if config.GetBridgeId() == "" {
		return nil, status.Error(codes.InvalidArgument, "bridge_id is required")
	}
	if config.GetVlanId() == 0 || config.GetVlanId() > 4095 {
		return nil, status.Error(codes.InvalidArgument, "vlan_id must be between 1 and 4095")
	}

	bridgeName, found := s.findBridgeName(config.GetBridgeId())
	if !found {
		return nil, status.Error(codes.NotFound, "bridge not found")
	}

	// Check if VLAN already exists under read lock
	vlanKey := fmt.Sprintf("%s:%d", bridgeName, config.GetVlanId())
	s.mu.RLock()
	_, exists := s.vlans[vlanKey]
	s.mu.RUnlock()

	if exists {
		return nil, status.Error(codes.AlreadyExists, "VLAN already exists on this bridge")
	}

	client := s.getOVSClient()

	// Configure VLAN on the specified ports without holding the lock
	if err := setPortVLANs(ctx, client, config.GetPorts(), int64(config.GetVlanId())); err != nil {
		return nil, err
	}

	// Track the VLAN under write lock
	vlanID := fmt.Sprintf("vlan-%s-%d", bridgeName, config.GetVlanId())
	s.mu.Lock()
	s.vlans[vlanKey] = &vlanResource{
		id:        vlanID,
		vlanID:    config.GetVlanId(),
		bridgeID:  config.GetBridgeId(),
		name:      config.GetName(),
		ports:     config.GetPorts(),
		createdAt: time.Now(),
	}
	s.mu.Unlock()

	vlan := &platformv1.VLAN{
		Id:     vlanID,
		Config: config,
		Stats: &platformv1.VLANStats{
			PortCount: uint32(len(config.GetPorts())),
		},
		CreatedAt: timestamppb.New(time.Now()),
	}

	return &platformv1.CreateVLANResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "VLAN created successfully",
		},
		Vlan: vlan,
	}, nil
}

// SeedVLAN registers a single VLAN entry on the supplied bridge in the
// in-memory map WITHOUT applying any OVS port tags. Use this for
// reconciling configured (declarative) VLAN definitions at startup so
// the ListVLANs surface reflects what the operator intended, without
// pre-binding ports. Idempotent: a second seed for the same
// (bridgeName, vlanID) pair is a no-op and returns the existing entry.
//
// Ports are wired separately, either by the operator via CreateVLAN
// against a real port list or by a controller that watches for newly
// attached ports and applies the right tag.
func (s *SDNService) SeedVLAN(bridgeName, bridgeID string, vlanID uint32, name string) (*platformv1.VLAN, error) {
	if bridgeName == "" {
		return nil, &MessageError{Msg: "bridgeName is required"}
	}
	if vlanID == 0 || vlanID > 4095 {
		return nil, &MessageError{Msg: fmt.Sprintf("vlanID must be 1..4095, got %d", vlanID)}
	}

	vlanKey := fmt.Sprintf("%s:%d", bridgeName, vlanID)
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.vlans[vlanKey]; ok {
		return seedVLANToProto(existing, bridgeID), nil
	}

	res := &vlanResource{
		id:        fmt.Sprintf("vlan-%s-%d", bridgeName, vlanID),
		vlanID:    vlanID,
		bridgeID:  bridgeID,
		name:      name,
		ports:     nil,
		createdAt: time.Now(),
	}
	s.vlans[vlanKey] = res
	return seedVLANToProto(res, bridgeID), nil
}

func seedVLANToProto(r *vlanResource, bridgeID string) *platformv1.VLAN {
	return &platformv1.VLAN{
		Id: r.id,
		Config: &platformv1.VLANConfig{
			BridgeId: bridgeID,
			VlanId:   r.vlanID,
			Name:     r.name,
		},
		Stats: &platformv1.VLANStats{
			PortCount: uint32(len(r.ports)),
		},
		CreatedAt: timestamppb.New(r.createdAt),
	}
}

// DeleteVLAN deletes a VLAN configuration
func (s *SDNService) DeleteVLAN(ctx context.Context, req *platformv1.DeleteVLANRequest) (*platformv1.DeleteVLANResponse, error) {
	if req.GetBridgeId() == "" {
		return nil, status.Error(codes.InvalidArgument, "bridge_id is required")
	}
	if req.GetVlanId() == 0 || req.GetVlanId() > 4095 {
		return nil, status.Error(codes.InvalidArgument, "vlan_id must be between 1 and 4095")
	}

	bridgeName, found := s.findBridgeName(req.GetBridgeId())
	if !found {
		return nil, status.Error(codes.NotFound, "bridge not found")
	}

	// Check if VLAN exists and snapshot the port list under read lock
	vlanKey := fmt.Sprintf("%s:%d", bridgeName, req.GetVlanId())
	s.mu.RLock()
	vlanRes, exists := s.vlans[vlanKey]
	var ports []string
	if exists {
		ports = make([]string, len(vlanRes.ports))
		copy(ports, vlanRes.ports)
	}
	s.mu.RUnlock()

	if !exists {
		return nil, status.Error(codes.NotFound, "VLAN not found")
	}

	client := s.getOVSClient()

	// Remove VLAN from all ports without holding the lock. A port that no
	// longer exists counts as cleared; any other error keeps that port.
	var failed []string
	var firstErr error
	for _, portName := range ports {
		if err := client.SetPortVLAN(ctx, portName, 0); err != nil && !errors.Is(err, ovs.ErrPortNotFound) {
			failed = append(failed, portName)
			if firstErr == nil {
				firstErr = err
			}
		}
	}

	if len(failed) > 0 {
		// Keep the VLAN with only the ports still tagged, so a retry can
		// finish the cleanup.
		s.mu.Lock()
		if res, ok := s.vlans[vlanKey]; ok {
			res.ports = failed
		}
		s.mu.Unlock()
		return nil, status.Errorf(codes.Internal, "failed to clear VLAN from ports %s: %v", strings.Join(failed, ", "), firstErr)
	}

	// Remove from tracking under write lock
	s.mu.Lock()
	delete(s.vlans, vlanKey)
	s.mu.Unlock()

	return &platformv1.DeleteVLANResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "VLAN deleted successfully",
		},
	}, nil
}

// ListVLANs lists VLAN configurations
func (s *SDNService) ListVLANs(ctx context.Context, req *platformv1.ListVLANsRequest) (*platformv1.ListVLANsResponse, error) {
	if req.GetBridgeId() == "" {
		return nil, status.Error(codes.InvalidArgument, "bridge_id is required")
	}

	bridgeName, found := s.findBridgeName(req.GetBridgeId())
	if !found {
		return nil, status.Error(codes.NotFound, "bridge not found")
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	// Collect all VLANs for this bridge
	vlans := make([]*platformv1.VLAN, 0)
	for key, vlanRes := range s.vlans {
		// Check if this VLAN belongs to the requested bridge
		if strings.HasPrefix(key, bridgeName+":") {
			vlan := &platformv1.VLAN{
				Id: vlanRes.id,
				Config: &platformv1.VLANConfig{
					VlanId:   vlanRes.vlanID,
					Name:     vlanRes.name,
					BridgeId: vlanRes.bridgeID,
					Ports:    vlanRes.ports,
				},
				Stats: &platformv1.VLANStats{
					PortCount: uint32(len(vlanRes.ports)),
				},
				CreatedAt: timestamppb.New(vlanRes.createdAt),
			}
			vlans = append(vlans, vlan)
		}
	}

	return &platformv1.ListVLANsResponse{
		Vlans: vlans,
	}, nil
}

// AuthenticatePort refuses with policy.ErrPortAuthNotEnforced
// (FailedPrecondition): the switch does not enforce port authentication, so
// no certificate is checked and nothing is recorded (#304).
func (s *SDNService) AuthenticatePort(_ context.Context, _ *platformv1.AuthenticatePortRequest) (*platformv1.AuthenticatePortResponse, error) {
	return nil, policy.ErrPortAuthNotEnforced{Operation: "AuthenticatePort"}
}

// RevokePortAuth refuses with policy.ErrPortAuthNotEnforced
// (FailedPrecondition), for the same reason as AuthenticatePort.
func (s *SDNService) RevokePortAuth(_ context.Context, _ *platformv1.RevokePortAuthRequest) (*platformv1.RevokePortAuthResponse, error) {
	return nil, policy.ErrPortAuthNotEnforced{Operation: "RevokePortAuth"}
}

// GetPortStats retrieves port statistics
func (s *SDNService) GetPortStats(ctx context.Context, req *platformv1.GetPortStatsRequest) (*platformv1.GetPortStatsResponse, error) {
	if req.GetBridgeId() == "" {
		return nil, status.Error(codes.InvalidArgument, "bridge_id is required")
	}
	if req.GetPortId() == "" {
		return nil, status.Error(codes.InvalidArgument, "port_id is required")
	}

	portName, found, err := s.resolvePortName(ctx, req.GetBridgeId(), req.GetPortId())
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, status.Error(codes.NotFound, "port not found")
	}

	client := s.getOVSClient()

	// Get interface statistics from OVS without holding the lock
	iface, err := client.GetInterface(ctx, portName)
	if err != nil {
		return nil, status.Error(codes.Internal, fmt.Sprintf("failed to get interface: %v", err))
	}

	stats := &platformv1.PortStats{
		PacketsReceived: uint64(iface.Statistics["rx_packets"]),
		PacketsSent:     uint64(iface.Statistics["tx_packets"]),
		BytesReceived:   uint64(iface.Statistics["rx_bytes"]),
		BytesSent:       uint64(iface.Statistics["tx_bytes"]),
		Errors:          uint64(iface.Statistics["rx_errors"] + iface.Statistics["tx_errors"]),
		Dropped:         uint64(iface.Statistics["rx_dropped"] + iface.Statistics["tx_dropped"]),
	}

	return &platformv1.GetPortStatsResponse{
		Stats: stats,
	}, nil
}

// GetFlowStats retrieves flow statistics
func (s *SDNService) GetFlowStats(ctx context.Context, req *platformv1.GetFlowStatsRequest) (*platformv1.GetFlowStatsResponse, error) {
	if req.GetBridgeId() == "" {
		return nil, status.Error(codes.InvalidArgument, "bridge_id is required")
	}
	if req.GetFlowId() == "" {
		return nil, status.Error(codes.InvalidArgument, "flow_id is required")
	}

	bridgeName, found := s.findBridgeName(req.GetBridgeId())
	if !found {
		return nil, status.Error(codes.NotFound, "bridge not found")
	}

	// The ID is the flow's cookie; the stats request is scoped to exactly
	// that cookie. Handed to OVS as a match, the ID used to be emptied by
	// the encoder and the "stats" were the bridge's first flow's (#614).
	cookie, err := ovs.ParseFlowID(req.GetFlowId())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}

	client := s.getOVSClient()

	// Get flow statistics from OVS without holding the lock
	flows, err := client.GetFlowStats(ctx, bridgeName, fmt.Sprintf("cookie=0x%x/0x%x", cookie, ^uint64(0)))
	if err != nil {
		return nil, status.Error(codes.Internal, fmt.Sprintf("failed to get flow stats: %v", err))
	}

	if len(flows) == 0 {
		return nil, status.Error(codes.NotFound, "flow not found")
	}
	if len(flows) > 1 {
		return nil, status.Errorf(codes.FailedPrecondition, "flow %s is ambiguous: %d installed flows on bridge %s share its cookie; its counters cannot be told apart", req.GetFlowId(), len(flows), bridgeName)
	}

	// Exactly one flow carries the cookie: its counters
	flow := flows[0]
	stats := &platformv1.FlowStats{
		PacketCount:     uint64(flow.PacketCount),
		ByteCount:       uint64(flow.ByteCount),
		DurationSeconds: uint32(flow.Duration),
	}

	return &platformv1.GetFlowStatsResponse{
		Stats: stats,
	}, nil
}

// StreamFlowLogs streams flow log entries
func (s *SDNService) StreamFlowLogs(req *platformv1.StreamFlowLogsRequest, stream platformv1.SDNService_StreamFlowLogsServer) error {
	if req.GetBridgeId() == "" {
		return status.Error(codes.InvalidArgument, "bridge_id is required")
	}

	ctx := stream.Context()
	bridgeName, found, err := s.lookupBridgeName(ctx, req.GetBridgeId())
	if err != nil {
		return ovsCallError("failed to look up bridge", err)
	}
	if !found {
		return status.Error(codes.NotFound, "bridge not found")
	}

	client := s.getOVSClient()

	// Poll for flow updates periodically
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			// Get current flows
			flows, err := client.ListFlows(ctx, bridgeName)
			if ctx.Err() != nil {
				return nil
			}
			if err != nil {
				return ovsCallError("failed to list flows", err)
			}

			// Send flow log entries for each flow
			for _, flow := range flows {
				entry := &platformv1.FlowLogEntry{
					Timestamp: timestamppb.New(time.Now()),
					BridgeId:  req.GetBridgeId(),
					FlowId:    ovs.FlowIDPrefix + flow.Cookie,
					Action:    flow.Actions,
					Bytes:     uint64(flow.ByteCount),
				}

				if err := stream.Send(entry); err != nil {
					return err
				}
			}
		}
	}
}

// SetPortState sets the administrative state of a port
func (s *SDNService) SetPortState(ctx context.Context, req *platformv1.SetPortStateRequest) (*platformv1.SetPortStateResponse, error) {
	if req.GetBridgeId() == "" {
		return nil, status.Error(codes.InvalidArgument, "bridge_id is required")
	}
	if req.GetPortId() == "" {
		return nil, status.Error(codes.InvalidArgument, "port_id is required")
	}
	if req.GetAdminState() == "" {
		return nil, status.Error(codes.InvalidArgument, "admin_state is required")
	}
	if err := ovs.ValidateIngressPolicing(req.GetIngressRate(), req.GetIngressBurst()); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if err := ovs.ValidateEgressShaping(req.GetEgressRate(), req.GetEgressBurst()); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	// Ownership before OVS: no port is looked up for a tenant caller.
	if err := s.requireSystemTenantCaller(ctx, "sdn:write"); err != nil {
		return nil, err
	}

	portName, found, err := s.resolvePortName(ctx, req.GetBridgeId(), req.GetPortId())
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, status.Error(codes.NotFound, "port not found")
	}

	// Map admin_state string to OVS PortState
	var portState ovs.PortState
	switch strings.ToLower(req.GetAdminState()) {
	case "up":
		portState = ovs.PortStateUp
	case "down":
		portState = ovs.PortStateDown
	default:
		return nil, status.Error(codes.InvalidArgument, "admin_state must be 'up' or 'down'")
	}

	client := s.getOVSClient()

	// The switch is changed without holding the lock. The state and the rates
	// cannot be written as one step, so a port is never up without the rates
	// asked for: they are set before it comes up and after it goes down.
	rates := ovs.PortRates{
		IngressRate: req.GetIngressRate(), IngressBurst: req.GetIngressBurst(),
		EgressRate: req.GetEgressRate(), EgressBurst: req.GetEgressBurst(),
	}
	hasRates := rates.IngressRate > 0 || rates.EgressRate > 0
	if portState == ovs.PortStateUp {
		applied := ""
		if hasRates {
			if err := setPortRates(ctx, client, portName, rates, "the port was not brought up: "); err != nil {
				return nil, err
			}
			applied = "the port rates were set, but the port was not brought up: "
		}
		if err := setPortAdminState(ctx, client, portName, portState, applied); err != nil {
			return nil, err
		}
	} else {
		notApplied := ""
		if hasRates {
			notApplied = "the port rates were not set: "
		}
		if err := setPortAdminState(ctx, client, portName, portState, notApplied); err != nil {
			return nil, err
		}
		if hasRates {
			if err := setPortRates(ctx, client, portName, rates, "the port was taken down, but its rates were not set: "); err != nil {
				return nil, err
			}
		}
	}

	// Retrieve updated port information
	ovsPort, err := client.GetPort(ctx, portName)
	if err != nil {
		return nil, status.Error(codes.Internal, fmt.Sprintf(
			"the change to the port was applied, but the port was not read back: failed to get updated port: %v", err))
	}

	// The port reports the state the switch confirmed above.
	portStatus := platformv1.PortStatus_PORT_STATUS_DOWN
	if portState == ovs.PortStateUp {
		portStatus = platformv1.PortStatus_PORT_STATUS_UP
	}
	port := s.ovsPortToPb(ovsPort, req.GetBridgeId(), portStatus)

	return &platformv1.SetPortStateResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "port state updated successfully",
		},
		Port: port,
	}, nil
}

// setPortAdminState sets the admin state of a port. A failure is the status
// SetPortState answers; its message starts with outcome, which says what was
// and was not applied.
func setPortAdminState(ctx context.Context, client ovs.ClientInterface, portName string, state ovs.PortState, outcome string) error {
	err := client.SetPortState(ctx, portName, state)
	if errors.Is(err, ovs.ErrInterfaceNotFound) {
		// A bond has no interface of its own name: nothing was updated.
		return status.Error(codes.FailedPrecondition, fmt.Sprintf(
			"%sport %s has no interface of its own name (a bond?); admin state was not set", outcome, portName))
	}
	if err != nil {
		return status.Error(codes.Internal, fmt.Sprintf("%sfailed to set port state: %v", outcome, err))
	}
	return nil
}

// setPortRates sets the rates of a port, both or neither; a zero rate leaves
// that limit as it is. A failure is the status SetPortState answers; its
// message starts with outcome, which says what was and was not applied.
func setPortRates(ctx context.Context, client ovs.ClientInterface, portName string, rates ovs.PortRates, outcome string) error {
	err := client.SetPortRates(ctx, portName, rates)
	if errors.Is(err, ovs.ErrInterfaceNotFound) {
		return status.Error(codes.NotFound, outcome+"port interface not found")
	}
	if errors.Is(err, ovs.ErrPortNotFound) {
		return status.Error(codes.NotFound, outcome+"port not found")
	}
	if err != nil {
		return status.Error(codes.Internal, fmt.Sprintf("%sfailed to set port rates: %v", outcome, err))
	}
	return nil
}

// ApplyPolicy applies a network policy by translating it into OpenFlow rules
// on its bridge targets. Every effective priority (the rule's, else the
// policy's) must fit OpenFlow's 16 bits, or the call is InvalidArgument
// before anything changes. Every flow of an enabled policy must encode (its
// cookie, match and actions convert to an OpenFlow flow mod), or the call
// is InvalidArgument with the record and switch untouched. An enabled
// policy whose flow install fails
// returns Internal: every flow this call attempted, the failing one
// included, is removed and the prior enabled record's rules re-added
// (OFPFC_ADD replaces a same-match flow; every one is attempted), and the prior record stays in
// place, marked "error" only if that rollback failed; a new policy whose
// rollback failed is stored "error". Either way the attempted flows whose
// removal failed join the record's pending flows.
// A record's pending flows are those that may still be on the switch
// beyond what its enabled rules install (old or attempted flows whose
// removal failed); every withdrawal and conflict check includes them, and
// they are dropped only once their removal is confirmed.
// An enabled reapply that succeeds removes the prior record's enabled and
// pending flows the new set does not replace (another bridge, priority or
// match); if that fails the new record is stored "error" with the flows not
// removed pending, and the call returns Internal.
// Reapplying with enabled=false removes the prior record's enabled and
// pending flows and stores the policy "inactive"; if the removal fails the
// call returns Internal and the prior record stays, marked "error" with the
// flows not removed pending. Withdrawal and rollback use the bridges the
// prior record's flows were installed on.
// A target bridge that does not exist is NotFound; a bridge lookup that
// fails is Unavailable. An enabled policy whose flow (bridge, table,
// priority, match) another policy already installs or has pending is refused
// FailedPrecondition, so withdrawing one never deletes the other's flow;
// the key compares the table and priority as encoded on the wire.
// Every policy flow carries the policy's cookie (policyFlowCookie) and every
// strict delete of a rollback or withdrawal is restricted to it, so only the
// policy's own entries are removed. Before any write the installed flows of
// each target entry are read: an entry held by a flow with another cookie
// (one SDNService.AddFlow installed, say) is refused FailedPrecondition, and
// a read that fails is Unavailable. The rollback's restore of the prior
// record's rules attempts every prior flow and joins the errors.
// The cookie carries only a 32-bit hash of the policy ID: an enabled apply
// whose hash another in-memory policy record holds is refused
// FailedPrecondition. The claim lives in memory only, so a delete, a
// disable or a clean rollback leaves no reservation. A surviving flow under
// the policy's cookie hash at an entry its in-memory record does not hold
// is refused FailedPrecondition, as the hash cannot tell the policy from a
// colliding ID: with no record, a reapply after a restart is refused too.
// The whole call runs under policyMu.
func (s *SDNService) ApplyPolicy(ctx context.Context, req *platformv1.ApplyPolicyRequest) (*platformv1.ApplyPolicyResponse, error) {
	policy, err := s.applyPolicy(ctx, req.GetPolicyId(), req.GetConfig(), false)
	if err != nil {
		return nil, err
	}
	return &platformv1.ApplyPolicyResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "policy applied successfully",
		},
		Policy: policy,
	}, nil
}

// CreatePolicy creates a policy only when its ID has no record: unlike
// ApplyPolicy it never replaces one, and answers AlreadyExists, before any
// switch change, when the requested ID is taken. The check and the record
// write happen under the one policyMu hold ApplyPolicy and DeletePolicy
// take, so concurrent creates of one ID give exactly one success (#2533).
func (s *SDNService) CreatePolicy(ctx context.Context, req *platformv1.CreatePolicyRequest) (*platformv1.CreatePolicyResponse, error) {
	policy, err := s.applyPolicy(ctx, req.GetPolicyId(), req.GetConfig(), true)
	if err != nil {
		return nil, err
	}
	return &platformv1.CreatePolicyResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "policy created successfully",
		},
		Policy: policy,
	}, nil
}

// applyPolicy is the body of ApplyPolicy and CreatePolicy. With createOnly
// set, a policy ID that already has a record is refused with AlreadyExists.
func (s *SDNService) applyPolicy(ctx context.Context, policyID string, config *platformv1.PolicyConfig, createOnly bool) (*platformv1.Policy, error) {
	if config == nil {
		return nil, status.Error(codes.InvalidArgument, "config is required")
	}

	if config.GetName() == "" {
		return nil, status.Error(codes.InvalidArgument, "policy name is required")
	}

	// Determine policy ID
	if policyID == "" {
		// Random, not a timestamp: two policies applied within the clock's
		// resolution would otherwise share an ID (#284).
		policyID = "policy-" + uuid.NewString()
	}

	// OpenFlow priorities are 16-bit: refuse an effective priority (the
	// rule's, else the policy's) the wire encoding would truncate, before
	// any lock or switch change (#2234).
	for _, rule := range config.GetRules() {
		if err := unenforcedPolicyMatch(rule.GetMatch()); err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "rule %q: %v", rule.GetRuleId(), err)
		}
		priority := rule.GetPriority()
		if priority == 0 {
			priority = config.GetPriority()
		}
		if priority < 0 || priority > math.MaxUint16 {
			return nil, status.Errorf(codes.InvalidArgument,
				"rule %q priority %d is outside the OpenFlow range 0..%d", rule.GetRuleId(), priority, math.MaxUint16)
		}
	}

	// Serialize the whole transaction: snapshot, OVS changes and record
	// write, so a concurrent disable and reapply cannot interleave (#2234).
	s.policyMu.Lock()
	defer s.policyMu.Unlock()

	// Check for duplicate policy name and snapshot the prior record and the
	// other enabled policies under read lock: a reapply that fails must
	// restore what it replaced, and no flow may replace another policy's.
	s.mu.RLock()
	var prior *policyResource
	if p, ok := s.policies[policyID]; ok {
		if createOnly {
			s.mu.RUnlock()
			return nil, status.Errorf(codes.AlreadyExists, "policy %q already exists", policyID)
		}
		snapshot := *p
		prior = &snapshot
	}
	var others []policyResource
	for id, p := range s.policies {
		if p.name == config.GetName() && id != policyID {
			s.mu.RUnlock()
			return nil, status.Error(codes.AlreadyExists, "policy with this name already exists")
		}
		if id != policyID && (p.enabled || len(p.pendingFlows) > 0) {
			others = append(others, *p)
		}
	}
	s.mu.RUnlock()

	// Convert PolicyType enum to string for internal tracking
	policyType := strings.ToLower(strings.TrimPrefix(config.GetType().String(), "POLICY_TYPE_"))

	client := s.getOVSClient()
	// A disabled policy with no prior flows installs and withdraws
	// nothing, so it is recorded without OVS; anything else needs it.
	if client == nil && (config.GetEnabled() || (prior != nil && len(s.recordFlows(*prior)) > 0)) {
		return nil, errOVSUnavailable
	}

	// Validate every target before any flow is installed: a non-bridge
	// target or an unresolved bridge fails the whole call (#2234).
	bridgeNames := make([]string, 0, len(config.GetTargets()))
	for _, target := range config.GetTargets() {
		if target.GetType() != platformv1.PolicyTargetType_POLICY_TARGET_TYPE_BRIDGE {
			return nil, status.Errorf(codes.InvalidArgument, "policy target %q is not a bridge", target.GetId())
		}
		bridgeName, found, err := s.lookupBridgeName(ctx, target.GetId())
		if err != nil {
			return nil, status.Errorf(codes.Unavailable, "look up bridge %q: %v", target.GetId(), err)
		}
		if !found {
			return nil, status.Errorf(codes.NotFound, "bridge %q not found", target.GetId())
		}
		bridgeNames = append(bridgeNames, bridgeName)
	}

	// Install or withdraw OpenFlow rules without holding the lock.
	var flowIDs []string
	policyStatus := "inactive"
	if config.GetEnabled() {
		policyStatus = "active"
		flows, err := s.policyFlows(policyID, bridgeNames, config.GetRules(), config.GetPriority())
		if err != nil {
			// A rule whose match cannot carry its OpenFlow prerequisites
			// is refused before the conflict check and before any install.
			return nil, status.Errorf(codes.InvalidArgument, "%v", err)
		}
		// Two rules on one entry install one switch flow while the record
		// keeps both cookies, so a delete could miss it: refuse them.
		if first, dup, ok := duplicatePolicyFlow(flows); ok {
			return nil, status.Errorf(codes.InvalidArgument,
				"rules %q and %q share bridge %s table %d priority %d and match %q",
				first.ruleID, dup.ruleID, dup.bridge, dup.mod.Table, dup.mod.Priority, dup.mod.Match)
		}
		// A record proves ownership only of the entries it installed or
		// has pending; a disabled record holds none.
		recorded := make(map[policyFlowKey]struct{})
		if prior != nil {
			for _, flow := range s.recordFlows(*prior) {
				recorded[flowKey(flow)] = struct{}{}
			}
		}
		// The cookie carries a truncated hash of the policy ID: two IDs
		// with one hash would share flow IDs and stats, so refuse it. The
		// check reads the in-memory records, and the switch's surviving
		// flows too: a same-hash flow at an entry the record does not hold
		// (every entry after a restart, or of a disabled record) may be
		// another policy's, so it is refused.
		if owner, ok := policyCookieCollision(policyID, others); ok {
			return nil, status.Errorf(codes.FailedPrecondition,
				"policy %q flow cookies collide with those of policy %q; apply it under another ID", policyID, owner)
		}
		bridge, fl, err := s.survivingCookieCollision(ctx, client, policyID, recorded, flows)
		if err != nil {
			return nil, status.Errorf(codes.Unavailable, "%v", err)
		}
		if fl != nil {
			return nil, status.Errorf(codes.FailedPrecondition,
				"a surviving flow with cookie %s on bridge %s priority %d match %q carries the flow cookie hash of policy %q; apply it under another ID",
				fl.Cookie, bridge, fl.Priority, fl.Match, policyID)
		}
		if owner, flow, ok := s.conflictingPolicyFlow(flows, others); ok {
			return nil, status.Errorf(codes.FailedPrecondition,
				"policy %q already installs a flow on bridge %s with priority %d and match %q",
				owner, flow.bridge, flow.mod.Priority, flow.mod.Match)
		}
		// A flow that does not encode fails locally, in AddFlow and in the
		// strict delete of a rollback alike: refuse it before anything is
		// installed or stored, so an error never means an uncertain write.
		for _, flow := range flows {
			if err := ovs.ValidateFlowMod(flow.mod); err != nil {
				return nil, status.Errorf(codes.InvalidArgument, "rule %q does not encode as an OpenFlow flow: %v", flow.ruleID, err)
			}
		}
		// OFPFC_ADD replaces whatever holds an entry, whatever its cookie:
		// refuse an entry a flow with another cookie (SDNService.AddFlow,
		// another owner) holds, before any write, so the policy never
		// replaces, and its strict deletes never meet, a flow it does not own.
		adopted, occupied, occupant, err := s.occupiedPolicyFlow(ctx, client, policyID, recorded, flows)
		if err != nil {
			return nil, status.Errorf(codes.Unavailable, "%v", err)
		}
		if occupant != nil {
			return nil, status.Errorf(codes.FailedPrecondition,
				"a flow with cookie %s already holds bridge %s priority %d match %q",
				occupant.Cookie, occupied.bridge, occupied.mod.Priority, occupied.mod.Match)
		}
		attempted, err := s.installPolicyFlows(ctx, client, flows)
		if err != nil {
			// The failing AddFlow may have reached the switch (a barrier
			// can time out after the write), so every attempted flow is
			// removed. Policy flows carry the policy's cookie and the
			// strict deletes are restricted to it, so a flow another owner
			// installed at the same entry (one the pre-check could not
			// see) survives. OFPFC_ADD replaced any prior flow of this
			// policy with the same table, priority and match, so removing
			// them can remove a prior rule too: remove them, then re-add
			// the prior enabled rules, attempting every one even when one
			// fails. The rollback runs on a context detached from the
			// request: a canceled or timed-out request must still restore
			// every prior flow.
			rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), policyRollbackTimeout)
			defer cancel()
			failed, rollbackErr := s.removePolicyFlows(rbCtx, client, flows[:attempted])
			// An attempted flow replaced any cookie-0 legacy flow it
			// adopted, and no prior record holds that flow: re-add it so
			// the rule it enforced before the apply still holds.
			if reErr := s.restorePolicyFlows(rbCtx, client, adoptedWithin(adopted, flows[:attempted])); reErr != nil {
				rollbackErr = errors.Join(rollbackErr, reErr)
			}
			if prior != nil && prior.enabled {
				// The prior rules were accepted when stored, so every one
				// encodes; one that did not would add no flow here.
				// A prior flow whose entry another cookie now holds (a raw
				// add at a rule the new set drops replaced it) is no longer
				// the policy's to write: restoring it would overwrite that
				// owner's flow, so only empty or still-owned entries return.
				priorFlows, _ := s.policyFlows(policyID, prior.bridgeNames, prior.rules, prior.priority)
				priorFlows, heldErr := s.unheldPolicyFlows(rbCtx, client, priorFlows, policyID)
				if heldErr != nil {
					rollbackErr = errors.Join(rollbackErr, heldErr)
				}
				if reErr := s.restorePolicyFlows(rbCtx, client, priorFlows); reErr != nil {
					rollbackErr = errors.Join(rollbackErr, reErr)
				}
			}
			if rollbackErr == nil {
				return nil, status.Errorf(codes.Internal, "install policy flows: %v", err)
			}
			if prior != nil {
				// Keep the prior configuration and add the attempted
				// flows whose removal failed to its pending inventory.
				if mErr := s.markPolicyError(policyID, mergePolicyFlows(prior.pendingFlows, failed)); mErr != nil {
					rollbackErr = errors.Join(rollbackErr, mErr)
				}
			} else {
				// Keep a record of the flows that may still be installed,
				// so a later disable or delete can remove them.
				if _, sErr := s.storePolicy(policyID, policyType, config, bridgeNames, "error", nil, failed); sErr != nil {
					rollbackErr = errors.Join(rollbackErr, sErr)
				}
			}
			return nil, status.Errorf(codes.Internal, "install policy flows: %v; rollback: %v", err, rollbackErr)
		}
		for _, flow := range flows {
			flowIDs = append(flowIDs, fmt.Sprintf("policy-%s-rule-%s-%s", policyID, flow.ruleID, uuid.NewString()))
		}
		// Withdraw the prior record's flows (enabled and pending) the new
		// set does not replace (another bridge, priority or match): once
		// the prior record is overwritten nothing would remove them.
		if prior != nil {
			if failed, err := s.removePolicyFlows(ctx, client, stalePolicyFlows(s.recordFlows(*prior), flows)); err != nil {
				if _, sErr := s.storePolicy(policyID, policyType, config, bridgeNames, "error", flowIDs, failed); sErr != nil {
					err = errors.Join(err, sErr)
				}
				return nil, status.Errorf(codes.Internal, "remove replaced policy flows: %v", err)
			}
		}
	} else if prior != nil {
		// Withdraw every flow the prior record may have on the switch; if
		// that fails they stay enforced, so the record must not say
		// inactive, and the flows not removed stay pending.
		if failed, err := s.removePolicyFlows(ctx, client, s.recordFlows(*prior)); err != nil {
			if mErr := s.markPolicyError(policyID, failed); mErr != nil {
				err = errors.Join(err, mErr)
			}
			return nil, status.Errorf(codes.Internal, "remove policy flows: %v", err)
		}
	}

	stored, err := s.storePolicy(policyID, policyType, config, bridgeNames, policyStatus, flowIDs, nil)
	if err != nil {
		// The switch holds the flows and the in-memory record owns them,
		// but a restart would lose that ownership: report it.
		return nil, status.Errorf(codes.Internal, "%v", err)
	}
	return stored, nil
}

// GetPolicy retrieves a policy by ID
func (s *SDNService) GetPolicy(ctx context.Context, req *platformv1.GetPolicyRequest) (*platformv1.GetPolicyResponse, error) {
	if req.GetPolicyId() == "" {
		return nil, status.Error(codes.InvalidArgument, "policy_id is required")
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	// Find policy by ID or name
	foundID, foundPolicy := s.findPolicyLocked(req.GetPolicyId())

	if foundPolicy == nil {
		return nil, status.Error(codes.NotFound, "policy not found")
	}

	return &platformv1.GetPolicyResponse{
		Policy: s.policyResourceToPb(foundID, foundPolicy),
	}, nil
}

// findPolicyLocked resolves key to a policy: the exact ID first, and a name
// only when no policy has that ID, so a policy whose name equals another's
// ID never shadows it. The caller holds s.mu.
func (s *SDNService) findPolicyLocked(key string) (string, *policyResource) {
	if p, ok := s.policies[key]; ok {
		return key, p
	}
	for id, p := range s.policies {
		if p.name == key {
			return id, p
		}
	}
	return "", nil
}

// ListPolicies lists all policies with optional filtering
func (s *SDNService) ListPolicies(ctx context.Context, req *platformv1.ListPoliciesRequest) (*platformv1.ListPoliciesResponse, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	policies := make([]*platformv1.Policy, 0, len(s.policies))
	// Accept the enum name ("POLICY_TYPE_ACL") as well as the short name ("acl").
	want := strings.ToLower(strings.TrimPrefix(strings.ToUpper(req.GetType()), "POLICY_TYPE_"))
	for id, p := range s.policies {
		// Filter by type if specified
		if req.GetType() != "" && p.policyType != want {
			continue
		}

		// Filter by target ID if specified
		if req.GetTargetId() != "" {
			found := false
			for _, t := range p.targets {
				if t.GetId() == req.GetTargetId() {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}

		policies = append(policies, s.policyResourceToPb(id, p))
	}

	return &platformv1.ListPoliciesResponse{
		Policies: policies,
	}, nil
}

// DeletePolicy removes a policy and its associated OpenFlow rules
func (s *SDNService) DeletePolicy(ctx context.Context, req *platformv1.DeletePolicyRequest) (*platformv1.DeletePolicyResponse, error) {
	return s.deletePolicy(ctx, req.GetPolicyId(), false)
}

// DeletePolicyByID deletes the policy whose ID is exactly id. Unlike
// DeletePolicy it never falls back to a policy name: a missing ID is
// NotFound even when another policy is named after it. The REST route
// DELETE /policies/{id} uses it.
func (s *SDNService) DeletePolicyByID(ctx context.Context, id string) (*platformv1.DeletePolicyResponse, error) {
	return s.deletePolicy(ctx, id, true)
}

// deletePolicy removes the policy keyed by key: by exact ID only when
// exactID is set, else by ID or name.
func (s *SDNService) deletePolicy(ctx context.Context, key string, exactID bool) (*platformv1.DeletePolicyResponse, error) {
	if key == "" {
		return nil, status.Error(codes.InvalidArgument, "policy_id is required")
	}

	// Serialize with ApplyPolicy from snapshot to record removal.
	s.policyMu.Lock()
	defer s.policyMu.Unlock()

	// Find policy by ID or name and snapshot its data under read lock
	s.mu.RLock()
	var record policyResource
	var foundID string
	var found *policyResource
	if exactID {
		if p, ok := s.policies[key]; ok {
			foundID, found = key, p
		}
	} else {
		foundID, found = s.findPolicyLocked(key)
	}
	if found != nil {
		record = *found
	}
	s.mu.RUnlock()

	if foundID == "" {
		return nil, status.Error(codes.NotFound, "policy not found")
	}

	// Remove exactly the flows the record may have on the switch (its
	// enabled rules' flows and any pending ones), by their strict key, on
	// the bridges they were installed on: a match-based delete would remove
	// another policy's flow with the same match (#2234). A disabled record
	// with no pending flows has none.
	flows := s.recordFlows(record)
	if failed, err := s.removePolicyFlows(ctx, s.getOVSClient(), flows); err != nil {
		if mErr := s.markPolicyError(foundID, failed); mErr != nil {
			err = errors.Join(err, mErr)
		}
		return nil, status.Errorf(codes.Internal, "remove policy flows: %v", err)
	}

	// Remove from tracking under write lock
	s.mu.Lock()
	delete(s.policies, foundID)
	s.mu.Unlock()
	if saveErr := s.savePolicies(); saveErr != nil {
		// The flows are gone; a stored record that survives a restart
		// only names flows a later delete finds absent.
		return nil, status.Errorf(codes.Internal, "policy flows removed; persist removal of policy %q: %v", foundID, saveErr)
	}

	return &platformv1.DeletePolicyResponse{
		Status: &platformv1.Status{
			Success: true,
			Message: "policy deleted successfully",
		},
	}, nil
}

// policyRuleToFlowMod converts a policy rule to an OVS FlowMod
//
// The match is built through the flow codec (flowMatchToOVS), so every
// address, protocol or port term carries the OpenFlow prerequisites a switch
// requires (dl_type for an address or protocol, nw_proto for a port). A rule
// whose match cannot carry them is an error naming the field.
func (s *SDNService) policyRuleToFlowMod(rule *platformv1.PolicyRule, policyPriority int32) (*ovs.FlowMod, error) {
	flowMod := &ovs.FlowMod{
		Priority: int(rule.GetPriority()),
	}
	if flowMod.Priority == 0 {
		flowMod.Priority = int(policyPriority)
	}

	flowMatch, err := policyRuleFlowMatch(rule.GetMatch())
	if err != nil {
		return nil, err
	}
	if flowMod.Match, err = flowMatchToOVS(flowMatch); err != nil {
		return nil, err
	}

	// Map policy action to OpenFlow action. Only the actions a flow can
	// enforce are accepted: an unset, rate-limit, mirror or unknown action
	// was installed as "normal" (allow) before, which silently lets
	// through traffic the rule meant to shape or copy.
	switch rule.GetAction() {
	case platformv1.PolicyRuleAction_POLICY_RULE_ACTION_ALLOW:
		flowMod.Actions = "normal"
	case platformv1.PolicyRuleAction_POLICY_RULE_ACTION_DENY:
		flowMod.Actions = "drop"
	case platformv1.PolicyRuleAction_POLICY_RULE_ACTION_REDIRECT:
		if rule.GetActionValue() == "" {
			return nil, fmt.Errorf("a redirect action needs action_value naming the output port")
		}
		flowMod.Actions = fmt.Sprintf("output:%s", rule.GetActionValue())
	case platformv1.PolicyRuleAction_POLICY_RULE_ACTION_LOG:
		flowMod.Actions = "controller"
	default:
		return nil, fmt.Errorf("action %s is not supported on an enabled policy (allow, deny, redirect, log)", rule.GetAction())
	}

	return flowMod, nil
}

// policyRuleFlowMatch maps a policy rule's match to the flow API's match, so
// the policy path shares the flow codec's encoding. Ports are only matched
// under tcp or udp; icmp is pinned to IPv4 and icmpv6 to IPv6, so the codec
// refuses an address of the other family. Protocol 0 is refused: ip_proto 0
// means unset in FlowMatch, so it would encode no nw_proto term.
// unenforcedPolicyMatch returns an ErrUnencodableFlow naming the first match
// field no policy flow encodes: direction, interface, DSCP or application.
// A rule naming one was installed without it and matched more traffic than
// asked, so it is refused instead.
func unenforcedPolicyMatch(match *platformv1.PolicyRuleMatch) error {
	const reason = "policy flows do not enforce this field; leave it empty"
	switch {
	case match.GetDirection() != "":
		return ErrUnencodableFlow{Field: "match.direction", Reason: reason}
	case match.GetInterface() != "":
		return ErrUnencodableFlow{Field: "match.interface", Reason: reason}
	case match.GetDscp() != 0:
		return ErrUnencodableFlow{Field: "match.dscp", Reason: reason}
	case match.GetApplication() != "":
		return ErrUnencodableFlow{Field: "match.application", Reason: reason}
	}
	return nil
}

func policyRuleFlowMatch(match *platformv1.PolicyRuleMatch) (*platformv1.FlowMatch, error) {
	if match == nil {
		return nil, nil
	}
	if err := unenforcedPolicyMatch(match); err != nil {
		return nil, err
	}
	flowMatch := &platformv1.FlowMatch{
		IpSrc:  match.GetSourceIp(),
		IpDst:  match.GetDestinationIp(),
		VlanId: match.GetVlanId(),
	}
	if protocol := match.GetProtocol(); protocol != "" {
		number := policyProtocolNumber(protocol)
		proto, err := strconv.ParseUint(number, 10, 8)
		if err != nil {
			return nil, ErrUnencodableFlow{Field: "match.protocol", Reason: fmt.Sprintf("%q is not a known protocol or a protocol number", protocol)}
		}
		if proto == 0 {
			return nil, ErrUnencodableFlow{Field: "match.protocol", Reason: fmt.Sprintf("%q is IP protocol 0, which the flow match cannot tell from no protocol; leave protocol empty to match any protocol", protocol)}
		}
		flowMatch.IpProto = uint32(proto)
		switch proto {
		case ipProtoICMP:
			flowMatch.EthType = etherTypeIPv4
		case ipProtoICMPv6:
			flowMatch.EthType = etherTypeIPv6
		}
	}

	srcPort, dstPort := match.GetSourcePort(), match.GetDestinationPort()
	if srcPort == 0 && dstPort == 0 {
		return flowMatch, nil
	}
	field := "match.destination_port"
	if srcPort > 0 {
		field = "match.source_port"
	}
	switch {
	case match.GetProtocol() == "":
		return nil, ErrUnencodableFlow{Field: field, Reason: "a port needs protocol tcp or udp"}
	case flowMatch.GetIpProto() == ipProtoTCP:
		flowMatch.TcpSrc, flowMatch.TcpDst = srcPort, dstPort
	case flowMatch.GetIpProto() == ipProtoUDP:
		flowMatch.UdpSrc, flowMatch.UdpDst = srcPort, dstPort
	default:
		return nil, ErrUnencodableFlow{Field: field, Reason: fmt.Sprintf("protocol %q has no ports; a port needs protocol tcp or udp", match.GetProtocol())}
	}
	return flowMatch, nil
}

const (
	ipProtoICMP   = 1
	ipProtoICMPv6 = 58
)

// policyRuleToMatchString converts a policy rule to an OVS match string for deletion
// policyFlow is one OpenFlow rule a policy rule installs on one bridge.
// policyProtocolNumber returns the IP protocol number nw_proto encodes for
// a policy rule's protocol: the OpenFlow match takes a number, so a name
// (tcp, udp, icmp, icmpv6, sctp) is translated; anything else is returned as
// given, and a value that is not a number fails flow validation. A value
// that parses to 0 is refused by policyRuleFlowMatch, because ip_proto 0
// means unset in FlowMatch and would encode no nw_proto term.
func policyProtocolNumber(protocol string) string {
	switch strings.ToLower(protocol) {
	case "icmp":
		return "1"
	case "tcp":
		return "6"
	case "udp":
		return "17"
	case "icmpv6", "ipv6-icmp":
		return "58"
	case "sctp":
		return "132"
	}
	return protocol
}

type policyFlow struct {
	bridge string
	ruleID string
	mod    *ovs.FlowMod
}

// policyFlowCookieOwner marks a flow a policy installs. It is distinct from
// ovs.APIFlowCookieOwner (flows SDNService.AddFlow adds) and from the
// gateway's 0xF1BE family, so no other owner's flow carries a policy cookie.
const policyFlowCookieOwner uint64 = 0xA9F2 << 48

// policyFlowCookie is the cookie of the flows a policy's rule installs:
// the owner prefix in the high 16 bits, the low 32 bits of an FNV-1a hash
// of the policy ID in the next 32, and the rule's index in the low 16. A
// flow's ID is its cookie, so each rule gets its own ID and its own stats
// (#1955); a strict delete with it removes only the policy's own entry,
// never a flow another owner installed at the same table, priority and
// match.
func policyFlowCookie(policyID string, ruleIndex int) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(policyID))
	return policyFlowCookieOwner | (h.Sum64()&(1<<32-1))<<16 | uint64(ruleIndex)&(1<<16-1)
}

// legacyPolicyFlowCookie is the cookie every flow of a policy carried before
// per-rule cookies: the owner prefix over the low 48 bits of the FNV-1a hash
// of the policy ID. ApplyPolicy adopts a flow under the requested policy's
// legacy cookie as its own, so a reapply over pre-upgrade flows replaces
// them; another policy's legacy cookie stays a foreign occupant.
func legacyPolicyFlowCookie(policyID string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(policyID))
	return policyFlowCookieOwner | h.Sum64()&(1<<48-1)
}

// parseFlowCookie reads a cookie as the switch or a FlowMod renders it.
func parseFlowCookie(cookie string) (uint64, bool) {
	v := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(cookie)), "0x")
	if v == "" {
		return 0, true
	}
	n, err := strconv.ParseUint(v, 16, 64)
	return n, err == nil
}

// maxPolicyRules is how many rules a policy may carry: the rule index
// takes the low 16 bits of the flow cookie.
const maxPolicyRules = 1 << 16

// samePolicyCookie reports whether two flow cookies are policy cookies of
// the same policy, whatever rule they name.
func samePolicyCookie(a, b string) bool {
	ca, errA := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(a)), "0x"), 16, 64)
	cb, errB := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(b)), "0x"), 16, 64)
	if errA != nil || errB != nil {
		return false
	}
	const ownerMask = uint64(0xFFFF) << 48
	return ca&ownerMask == policyFlowCookieOwner && ca>>16 == cb>>16
}

// policyCookieCollision returns the ID of the first of others whose flow
// cookies carry the same truncated policy hash as policyID: their flows
// would be indistinguishable on the switch (one flow ID, one stats entry).
func policyCookieCollision(policyID string, others []policyResource) (string, bool) {
	mine := policyFlowCookie(policyID, 0) >> 16
	for _, other := range others {
		if other.id != policyID && policyFlowCookie(other.id, 0)>>16 == mine {
			return other.id, true
		}
	}
	return "", false
}

// duplicatePolicyFlow returns two flows of one policy that occupy the same
// OpenFlow entry: the switch keeps only the later, so a strict delete with
// the earlier rule's cookie would miss it.
func duplicatePolicyFlow(flows []policyFlow) (policyFlow, policyFlow, bool) {
	seen := make(map[policyFlowKey]policyFlow, len(flows))
	for _, flow := range flows {
		key := flowKey(flow)
		if first, ok := seen[key]; ok {
			return first, flow, true
		}
		seen[key] = flow
	}
	return policyFlow{}, policyFlow{}, false
}

// policyFlows lists the flows the rules install on each bridge, bridge by
// bridge in rule order. Each flow carries its rule's policy cookie.
func (s *SDNService) policyFlows(policyID string, bridgeNames []string, rules []*platformv1.PolicyRule, priority int32) ([]policyFlow, error) {
	if len(rules) > maxPolicyRules {
		return nil, fmt.Errorf("a policy carries at most %d rules, got %d", maxPolicyRules, len(rules))
	}
	mods := make([]*ovs.FlowMod, len(rules))
	var errs []error
	for i, rule := range rules {
		mod, err := s.policyRuleToFlowMod(rule, priority)
		if err != nil {
			errs = append(errs, fmt.Errorf("rule %q: %w", rule.GetRuleId(), err))
			continue
		}
		mod.Cookie = fmt.Sprintf("0x%x", policyFlowCookie(policyID, i))
		mods[i] = mod
	}
	flows := make([]policyFlow, 0, len(bridgeNames)*len(rules))
	for _, bridgeName := range bridgeNames {
		for i, rule := range rules {
			if mods[i] == nil {
				continue
			}
			flows = append(flows, policyFlow{
				bridge: bridgeName,
				ruleID: rule.GetRuleId(),
				mod:    mods[i],
			})
		}
	}
	return flows, errors.Join(errs...)
}

// policyFlowKey identifies the OpenFlow entry a flow occupies: OFPFC_ADD
// replaces, and DeleteFlowStrict removes, whatever shares it.
type policyFlowKey struct {
	bridge   string
	table    uint8
	priority uint16
	match    string
}

// flowKey holds the table and priority as the wire encodes them (uint8 and
// uint16), so two flows that land on the same entry share a key.
func flowKey(flow policyFlow) policyFlowKey {
	// Key on the OXM match the switch receives, so match strings that
	// encode the same entry (host bits under a CIDR, a /32 against the bare
	// address) collide. An unparseable match keys on its raw text: AddFlow
	// refuses it as before.
	match := flow.mod.Match
	if canonical, err := ovs.CanonicalMatch(flow.mod.Match); err == nil {
		match = canonical
	}
	return policyFlowKey{
		bridge:   flow.bridge,
		table:    uint8(flow.mod.Table),
		priority: uint16(flow.mod.Priority),
		match:    match,
	}
}

// stalePolicyFlows returns the flows of old whose key no flow of current
// shares: an OFPFC_ADD of current did not replace them.
func stalePolicyFlows(old, current []policyFlow) []policyFlow {
	keep := make(map[policyFlowKey]struct{}, len(current))
	for _, flow := range current {
		keep[flowKey(flow)] = struct{}{}
	}
	var stale []policyFlow
	for _, flow := range old {
		if _, ok := keep[flowKey(flow)]; !ok {
			stale = append(stale, flow)
		}
	}
	return stale
}

// recordFlows lists every flow a record may have on the switch: its enabled
// rules' flows, then its pending flows, one per key.
func (s *SDNService) recordFlows(p policyResource) []policyFlow {
	var flows []policyFlow
	if p.enabled {
		// Stored rules were accepted by ApplyPolicy, so every one encodes;
		// a rule that did not would add no flow to the record.
		flows, _ = s.policyFlows(p.id, p.bridgeNames, p.rules, p.priority)
	}
	return mergePolicyFlows(flows, p.pendingFlows)
}

// mergePolicyFlows concatenates the lists in order, keeping the first flow
// of each (key, cookie). One entry can be uncertain under several cookies
// (a reorder moves a rule to another rule's index, so its cookie), and a
// strict delete removes only the cookie it names, so every variant is kept
// for the rollback and for DeletePolicy.
func mergePolicyFlows(lists ...[]policyFlow) []policyFlow {
	type variant struct {
		key    policyFlowKey
		cookie string
	}
	seen := make(map[variant]struct{})
	var out []policyFlow
	for _, list := range lists {
		for _, flow := range list {
			key := variant{key: flowKey(flow), cookie: flow.mod.Cookie}
			if n, ok := parseFlowCookie(flow.mod.Cookie); ok {
				key.cookie = strconv.FormatUint(n, 16)
			}
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, flow)
		}
	}
	return out
}

// conflictingPolicyFlow returns the ID of the first of others (policies
// other than the one being applied that are enabled or have pending flows)
// whose installed or pending flows share a key with flows, and the flow
// that collides.
func (s *SDNService) conflictingPolicyFlow(flows []policyFlow, others []policyResource) (string, policyFlow, bool) {
	if len(flows) == 0 {
		return "", policyFlow{}, false
	}
	wanted := make(map[policyFlowKey]policyFlow, len(flows))
	for _, flow := range flows {
		wanted[flowKey(flow)] = flow
	}
	for _, other := range others {
		for _, theirs := range s.recordFlows(other) {
			if flow, ok := wanted[flowKey(theirs)]; ok {
				return other.id, flow, true
			}
		}
	}
	return "", policyFlow{}, false
}

// occupiedPolicyFlow reads the installed flows of each flow's entry and
// returns the first of flows whose entry (bridge, table, priority,
// canonical match) a flow with a different cookie holds, with that
// occupant; nil when none does. Cookie-0 flows with the same actions and
// flows under policyID's legacy cookie are not occupants: they are
// returned as adopted, for the rollback to restore. The stats filter is not
// strict, so the flows it returns are keyed here.
//
// A flow under the policy's own cookie hash is the policy's own only at an
// entry its in-memory record (recorded) holds: the cookie carries a 32-bit
// hash of the policy ID, so anywhere else, every entry after a restart
// included, it may be a colliding ID's and is returned as the occupant.
func (s *SDNService) occupiedPolicyFlow(ctx context.Context, client ovs.ClientInterface, policyID string, recorded map[policyFlowKey]struct{}, flows []policyFlow) ([]policyFlow, policyFlow, *ovs.Flow, error) {
	var adopted []policyFlow
	for _, flow := range flows {
		filter := fmt.Sprintf("table=%d", flow.mod.Table)
		if flow.mod.Match != "" {
			filter += "," + flow.mod.Match
		}
		installed, err := client.GetFlowStats(ctx, flow.bridge, filter)
		if err != nil {
			return nil, policyFlow{}, nil, fmt.Errorf("read installed flows on bridge %s: %v", flow.bridge, err)
		}
		want := flowKey(flow)
		for _, fl := range installed {
			if fl == nil {
				continue
			}
			theirs := policyFlow{bridge: flow.bridge, mod: &ovs.FlowMod{Table: fl.Table, Priority: fl.Priority, Match: fl.Match}}
			if flowKey(theirs) != want {
				continue
			}
			// The policy's own flow, of this or an earlier apply (whose
			// rule order may differ), at an entry its record holds:
			// OFPFC_ADD replacing it is the apply. Without the record the
			// hash is no proof, so the flow is an occupant.
			ownCookie := fl.Cookie == flow.mod.Cookie || samePolicyCookie(fl.Cookie, flow.mod.Cookie)
			if ownCookie {
				if _, ok := recorded[want]; ok {
					continue
				}
				return nil, flow, fl, nil
			}
			// A cookie-0 flow with the same actions is this flow installed
			// before policy cookies, and a flow under the policy's legacy
			// cookie is this policy's flow from before per-rule cookies
			// (whatever its actions: the cookie names the policy). Adopt
			// either, and keep a copy so a failed apply can put it back.
			// Actions render "" for any instruction but APPLY_ACTIONS, so
			// such a cookie-0 flow is never adopted.
			legacy := false
			if n, ok := parseFlowCookie(fl.Cookie); ok && n == legacyPolicyFlowCookie(policyID) {
				legacy = true
			}
			if legacy || zeroFlowCookie(fl.Cookie) && fl.Actions != "" && fl.Actions == flow.mod.Actions {
				mod := *flow.mod
				mod.Cookie = fl.Cookie
				mod.Actions = fl.Actions
				adopted = append(adopted, policyFlow{bridge: flow.bridge, ruleID: flow.ruleID, mod: &mod})
				continue
			}
			return nil, flow, fl, nil
		}
	}
	return adopted, policyFlow{}, nil, nil
}

// survivingCookieCollision returns the first flow installed on a target
// bridge that carries policyID's flow cookie hash at an entry the policy's
// in-memory record (recorded) does not hold. The cookie carries only a
// 32-bit hash of the policy ID, so only the in-memory record proves an
// entry is the policy's own: any other such flow, every one after a
// restart included, may be another policy's, and replacing or sharing it
// would give both one flow ID and one stats entry. The flows are read with
// an unfiltered stats request because ListFlows reports no match.
func (s *SDNService) survivingCookieCollision(ctx context.Context, client ovs.ClientInterface, policyID string, recorded map[policyFlowKey]struct{}, flows []policyFlow) (string, *ovs.Flow, error) {
	own := fmt.Sprintf("0x%x", policyFlowCookie(policyID, 0))
	seen := make(map[string]struct{})
	for _, flow := range flows {
		bridge := flow.bridge
		if _, ok := seen[bridge]; ok {
			continue
		}
		seen[bridge] = struct{}{}
		installed, err := client.GetFlowStats(ctx, bridge, "")
		if err != nil {
			return "", nil, fmt.Errorf("read installed flows on bridge %s: %v", bridge, err)
		}
		for _, fl := range installed {
			if fl == nil || !samePolicyCookie(fl.Cookie, own) {
				continue
			}
			theirs := policyFlow{bridge: bridge, mod: &ovs.FlowMod{Table: fl.Table, Priority: fl.Priority, Match: fl.Match}}
			if _, ok := recorded[flowKey(theirs)]; !ok {
				return bridge, fl, nil
			}
		}
	}
	return "", nil, nil
}

// adoptedWithin returns the adopted legacy flows whose entry one of
// attempted was written to.
func adoptedWithin(adopted, attempted []policyFlow) []policyFlow {
	if len(adopted) == 0 {
		return nil
	}
	keys := make(map[policyFlowKey]struct{}, len(attempted))
	for _, flow := range attempted {
		keys[flowKey(flow)] = struct{}{}
	}
	var out []policyFlow
	for _, flow := range adopted {
		if _, ok := keys[flowKey(flow)]; ok {
			out = append(out, flow)
		}
	}
	return out
}

// zeroFlowCookie reports whether an installed flow's cookie is empty or zero.
func zeroFlowCookie(cookie string) bool {
	v := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(cookie)), "0x")
	if v == "" {
		return true
	}
	n, err := strconv.ParseUint(v, 16, 64)
	return err == nil && n == 0
}

// storePolicy writes the policy record under the write lock and returns
// its protobuf form. pendingFlows are the flows that may still be on the
// switch beyond what the config's enabled rules install.
func (s *SDNService) storePolicy(policyID, policyType string, config *platformv1.PolicyConfig, bridgeNames []string, policyStatus string, flowIDs []string, pendingFlows []policyFlow) (*platformv1.Policy, error) {
	now := time.Now()
	s.mu.Lock()
	if s.policies == nil {
		// The zone-only stub the daemon builds without OVS has no maps.
		s.policies = make(map[string]*policyResource)
	}
	s.policies[policyID] = &policyResource{
		id:          policyID,
		name:        config.GetName(),
		description: config.GetDescription(),
		policyType:  policyType,
		priority:    config.GetPriority(),
		enabled:     config.GetEnabled(),
		status:      policyStatus,
		rules:       config.GetRules(),
		targets:     config.GetTargets(),
		bridgeNames: bridgeNames,
		schedule:    config.GetSchedule(),
		createdAt:   now,
		updatedAt:   now,
		flowIDs:     flowIDs,

		pendingFlows: pendingFlows,
	}
	pb := s.policyResourceToPb(policyID, s.policies[policyID])
	s.mu.Unlock()
	// The in-memory record matches the switch whether or not the store
	// write succeeds, so it is kept; the caller reports the failure, and
	// PolicyStoreErr reports the store behind until a later write lands.
	if err := s.savePolicies(); err != nil {
		return nil, fmt.Errorf("persist policy %q: %w", policyID, err)
	}
	return pb, nil
}

// policyStoreVersion is the format of the policy store file.
const policyStoreVersion = 1

// storedPolicies is the policy store file: every policy record, with the
// rules, targets and schedule in their protobuf JSON form.
type storedPolicies struct {
	Version  int            `json:"version"`
	Policies []storedPolicy `json:"policies"`
}

type storedPolicy struct {
	ID           string             `json:"id"`
	Name         string             `json:"name"`
	Description  string             `json:"description,omitempty"`
	PolicyType   string             `json:"policy_type,omitempty"`
	Priority     int32              `json:"priority"`
	Enabled      bool               `json:"enabled"`
	Status       string             `json:"status"`
	Config       json.RawMessage    `json:"config"`
	BridgeNames  []string           `json:"bridge_names,omitempty"`
	CreatedAt    time.Time          `json:"created_at"`
	UpdatedAt    time.Time          `json:"updated_at"`
	FlowIDs      []string           `json:"flow_ids,omitempty"`
	PendingFlows []storedPolicyFlow `json:"pending_flows,omitempty"`
}

type storedPolicyFlow struct {
	Bridge      string `json:"bridge"`
	RuleID      string `json:"rule_id,omitempty"`
	Table       int    `json:"table"`
	Priority    int    `json:"priority"`
	Match       string `json:"match,omitempty"`
	Actions     string `json:"actions,omitempty"`
	Cookie      string `json:"cookie,omitempty"`
	IdleTimeout int    `json:"idle_timeout,omitempty"`
	HardTimeout int    `json:"hard_timeout,omitempty"`
}

// savePolicies writes every policy record to the policy store, if one is
// configured: the records are encoded under mu's read lock and written
// after it is released. The caller holds policyMu and not mu.
func (s *SDNService) savePolicies() error {
	if s.policyStorePath == "" {
		return nil
	}
	s.mu.RLock()
	data, err := s.encodePoliciesLocked()
	s.mu.RUnlock()
	if err != nil {
		s.setPolicyStoreErr(err)
		return err
	}
	return s.writePolicyStore(data)
}

// PolicyStoreErr reports the last policy store write's failure, or nil
// when the store on disk holds every record (#2461). A failed write keeps
// the in-memory change, which matches the switch; the next policy change
// writes every record again, so the store catches up.
func (s *SDNService) PolicyStoreErr() error {
	s.policyStoreMu.Lock()
	defer s.policyStoreMu.Unlock()
	return s.policyStoreErr
}

func (s *SDNService) setPolicyStoreErr(err error) {
	s.policyStoreMu.Lock()
	s.policyStoreErr = err
	s.policyStoreMu.Unlock()
}

// encodePoliciesLocked renders every policy record in the store format.
// The caller holds mu (read or write).
func (s *SDNService) encodePoliciesLocked() ([]byte, error) {
	file := storedPolicies{Version: policyStoreVersion, Policies: make([]storedPolicy, 0, len(s.policies))}
	ids := make([]string, 0, len(s.policies))
	for id := range s.policies {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		p := s.policies[id]
		config, err := protojson.Marshal(&platformv1.PolicyConfig{Rules: p.rules, Targets: p.targets, Schedule: p.schedule})
		if err != nil {
			return nil, fmt.Errorf("encode policy %q: %w", id, err)
		}
		rec := storedPolicy{
			ID: id, Name: p.name, Description: p.description, PolicyType: p.policyType,
			Priority: p.priority, Enabled: p.enabled, Status: p.status, Config: config,
			BridgeNames: p.bridgeNames, CreatedAt: p.createdAt, UpdatedAt: p.updatedAt, FlowIDs: p.flowIDs,
		}
		for _, flow := range p.pendingFlows {
			if flow.mod == nil {
				continue
			}
			rec.PendingFlows = append(rec.PendingFlows, storedPolicyFlow{
				Bridge: flow.bridge, RuleID: flow.ruleID, Table: flow.mod.Table, Priority: flow.mod.Priority,
				Match: flow.mod.Match, Actions: flow.mod.Actions, Cookie: flow.mod.Cookie,
				IdleTimeout: flow.mod.IdleTimeout, HardTimeout: flow.mod.HardTimeout,
			})
		}
		file.Policies = append(file.Policies, rec)
	}
	data, err := json.Marshal(file)
	if err != nil {
		return nil, fmt.Errorf("encode policy store: %w", err)
	}
	return data, nil
}

// writePolicyStore writes data to the policy store: to a temporary file in
// its directory, synced, renamed over the store, then the directory
// synced, so a crash or power loss leaves the old or the new store and
// never a partial one. The directory is kept owner-only (0700), since a
// store another user could replace would decide which flows a delete
// removes. Writes run under policyStoreMu, never under mu; every caller
// also holds policyMu, so the snapshots are written in the order taken.
func (s *SDNService) writePolicyStore(data []byte) (err error) {
	s.policyStoreMu.Lock()
	defer s.policyStoreMu.Unlock()
	defer func() { s.policyStoreErr = err }()
	dir := filepath.Dir(s.policyStorePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create policy store directory %s: %w", dir, err)
	}
	// MkdirAll leaves an existing directory's mode alone: tighten it.
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("restrict policy store directory %s to 0700: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".policies-*.tmp")
	if err != nil {
		return fmt.Errorf("create policy store temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("write policy store temp file %s: %w", tmpName, err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync policy store temp file %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close policy store temp file %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, s.policyStorePath); err != nil {
		return fmt.Errorf("replace policy store %s: %w", s.policyStorePath, err)
	}
	committed = true
	// The rename is durable only once the directory entry is synced.
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open policy store directory %s: %w", dir, err)
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return fmt.Errorf("sync policy store directory %s: %w", dir, syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close policy store directory %s: %w", dir, closeErr)
	}
	return nil
}

// loadPolicyStore restores the policy records from the policy store, if
// one is configured. A missing store holds no records (a first start);
// any other read or decode failure is returned, since starting without
// the records would leave their flows unmanageable.
func (s *SDNService) loadPolicyStore() error {
	if s.policyStorePath == "" {
		return nil
	}
	if err := checkPolicyStoreFile(s.policyStorePath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	data, err := os.ReadFile(s.policyStorePath)
	if err != nil {
		return fmt.Errorf("read policy store %s: %w", s.policyStorePath, err)
	}
	// The version is read on its own first, so a store of another version
	// whose fields have a different shape is refused by its version.
	var head struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return fmt.Errorf("decode policy store %s: %w", s.policyStorePath, err)
	}
	if head.Version != policyStoreVersion {
		return &ErrPolicyStoreVersion{Path: s.policyStorePath, Found: head.Version, Want: policyStoreVersion}
	}
	var file storedPolicies
	if err := json.Unmarshal(data, &file); err != nil {
		return fmt.Errorf("decode policy store %s: %w", s.policyStorePath, err)
	}
	policies := make(map[string]*policyResource, len(file.Policies))
	for i, rec := range file.Policies {
		if rec.ID == "" {
			return fmt.Errorf("policy store %s: record %d has no policy ID", s.policyStorePath, i)
		}
		if _, dup := policies[rec.ID]; dup {
			return fmt.Errorf("policy store %s: policy %q is recorded twice", s.policyStorePath, rec.ID)
		}
		if !storedPolicyStatuses[rec.Status] {
			return fmt.Errorf("policy store %s: policy %q has unknown status %q", s.policyStorePath, rec.ID, rec.Status)
		}
		var config platformv1.PolicyConfig
		if err := protojson.Unmarshal(rec.Config, &config); err != nil {
			return fmt.Errorf("policy store %s: decode policy %q: %w", s.policyStorePath, rec.ID, err)
		}
		if len(rec.BridgeNames) > 0 && len(rec.BridgeNames) != len(config.GetTargets()) {
			return fmt.Errorf("policy store %s: policy %q records %d bridges for %d targets",
				s.policyStorePath, rec.ID, len(rec.BridgeNames), len(config.GetTargets()))
		}
		p := &policyResource{
			id: rec.ID, name: rec.Name, description: rec.Description, policyType: rec.PolicyType,
			priority: rec.Priority, enabled: rec.Enabled, status: rec.Status,
			rules: config.GetRules(), targets: config.GetTargets(), schedule: config.GetSchedule(),
			bridgeNames: rec.BridgeNames, createdAt: rec.CreatedAt, updatedAt: rec.UpdatedAt, flowIDs: rec.FlowIDs,
		}
		for j, flow := range rec.PendingFlows {
			mod := &ovs.FlowMod{
				Table: flow.Table, Priority: flow.Priority, Match: flow.Match, Actions: flow.Actions,
				Cookie: flow.Cookie, IdleTimeout: flow.IdleTimeout, HardTimeout: flow.HardTimeout,
			}
			// A delete removes every pending flow: one outside the
			// policy's own cookie space could be another policy's flow
			// or one no policy owns, so the store is refused.
			if !policyOwnsCookie(flow.Cookie, rec.ID) {
				return fmt.Errorf("policy store %s: policy %q pending flow %d has cookie %q outside the policy's cookies",
					s.policyStorePath, rec.ID, j, flow.Cookie)
			}
			if flow.Bridge == "" {
				return fmt.Errorf("policy store %s: policy %q pending flow %d names no bridge", s.policyStorePath, rec.ID, j)
			}
			// OpenFlow tables run 0..254 and priorities are 16-bit.
			if flow.Table < 0 || flow.Table > 254 || flow.Priority < 0 || flow.Priority > math.MaxUint16 {
				return fmt.Errorf("policy store %s: policy %q pending flow %d has table %d priority %d outside the OpenFlow range",
					s.policyStorePath, rec.ID, j, flow.Table, flow.Priority)
			}
			if err := ovs.ValidateFlowMod(mod); err != nil {
				return fmt.Errorf("policy store %s: policy %q pending flow %d: %w", s.policyStorePath, rec.ID, j, err)
			}
			p.pendingFlows = append(p.pendingFlows, policyFlow{bridge: flow.Bridge, ruleID: flow.RuleID, mod: mod})
		}
		policies[rec.ID] = p
	}
	s.mu.Lock()
	s.policies = policies
	s.mu.Unlock()
	return nil
}

// storedPolicyStatuses are the statuses a policy record can carry.
var storedPolicyStatuses = map[string]bool{"active": true, "inactive": true, "error": true, "pending": true}

// checkPolicyStoreFile refuses a policy store another local user could
// have written: the records decide which flows a delete removes, so the
// store must be a regular file (not a link) owned by this process's user,
// in a directory owned by it, and neither writable by group or others.
// A missing store returns an error wrapping os.ErrNotExist.
func checkPolicyStoreFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("stat policy store %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("policy store %s is not a regular file (mode %s)", path, info.Mode())
	}
	if err := checkPolicyStoreOwner(path, info); err != nil {
		return err
	}
	// Whoever can write the directory can replace the file.
	dir := filepath.Dir(path)
	dirInfo, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("stat policy store directory %s: %w", dir, err)
	}
	return checkPolicyStoreOwner(dir, dirInfo)
}

func checkPolicyStoreOwner(path string, info os.FileInfo) error {
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("policy store path %s is writable by group or others (mode %s); restrict it to its owner", path, info.Mode().Perm())
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("policy store path %s is owned by uid %d, not this process's uid %d", path, st.Uid, os.Geteuid())
	}
	return nil
}

// policyReconcileTimeout bounds the start-up check of the restored
// records against the switch.
const policyReconcileTimeout = 30 * time.Second

// reconcileRestoredPolicies checks every restored active record against
// the switch: OpenFlow flows are not kept in OVSDB, so a host reboot or an
// ovs-vswitchd restart drops them while the bridges and the store remain.
// A record whose enabled rules' flows are not all installed (or whose
// bridge cannot be read) is marked error, so the API never reports a
// policy enforced that is not; an unchanged reapply installs the flows
// again and makes it active. A changed record is written to the store.
func (s *SDNService) reconcileRestoredPolicies(ctx context.Context) error {
	s.mu.RLock()
	var active []policyResource
	for _, p := range s.policies {
		if p.enabled && p.status == "active" {
			active = append(active, *p)
		}
	}
	client := s.ovsClient
	s.mu.RUnlock()
	if len(active) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, policyReconcileTimeout)
	defer cancel()

	installed := make(map[string]map[policyFlowKey][]string)
	listBridge := func(bridge string) (map[policyFlowKey][]string, error) {
		if got, ok := installed[bridge]; ok {
			return got, nil
		}
		if client == nil {
			return nil, errOVSUnavailable
		}
		flows, err := client.ListFlows(ctx, bridge)
		if err != nil {
			return nil, err
		}
		got := make(map[policyFlowKey][]string, len(flows))
		for _, fl := range flows {
			if fl == nil {
				continue
			}
			key := flowKey(policyFlow{bridge: bridge, mod: &ovs.FlowMod{Table: fl.Table, Priority: fl.Priority, Match: fl.Match}})
			got[key] = append(got[key], fl.Cookie)
		}
		installed[bridge] = got
		return got, nil
	}

	var lost []string
	for _, p := range active {
		want, _ := s.policyFlows(p.id, p.bridgeNames, p.rules, p.priority)
		for _, flow := range want {
			got, err := listBridge(flow.bridge)
			if err != nil {
				lost = append(lost, p.id)
				break
			}
			held := false
			for _, cookie := range got[flowKey(flow)] {
				if cookie == flow.mod.Cookie || samePolicyCookie(cookie, flow.mod.Cookie) {
					held = true
					break
				}
			}
			if !held {
				lost = append(lost, p.id)
				break
			}
		}
	}
	if len(lost) == 0 {
		return nil
	}
	now := time.Now()
	s.mu.Lock()
	for _, id := range lost {
		if p, ok := s.policies[id]; ok {
			p.status = "error"
			p.updatedAt = now
		}
	}
	s.mu.Unlock()
	if err := s.savePolicies(); err != nil {
		return fmt.Errorf("persist policies whose flows the switch lost: %w", err)
	}
	return nil
}

// policyRollbackTimeout bounds the ApplyPolicy rollback. The rollback runs
// on a context detached from the request, so it finishes when the request
// is canceled or timed out; the bound keeps a dead switch from holding
// policyMu forever.
const policyRollbackTimeout = 30 * time.Second

// installPolicyFlows adds the flows in order and stops at the first failure.
// It returns how many flows it attempted, the failing one included: an
// AddFlow that returns an error may still have installed its flow.
func (s *SDNService) installPolicyFlows(ctx context.Context, client ovs.ClientInterface, flows []policyFlow) (int, error) {
	for i, flow := range flows {
		if err := client.AddFlow(ctx, flow.bridge, flow.mod); err != nil {
			return i + 1, fmt.Errorf("bridge %s rule %s: %w", flow.bridge, flow.ruleID, err)
		}
	}
	return len(flows), nil
}

// restorePolicyFlows re-adds every flow, attempting each one even when an
// earlier one fails, and returns the joined per-flow errors: a failed
// restore on one bridge must not leave later rules absent.
func (s *SDNService) restorePolicyFlows(ctx context.Context, client ovs.ClientInterface, flows []policyFlow) error {
	var errs []error
	for _, flow := range flows {
		if err := client.AddFlow(ctx, flow.bridge, flow.mod); err != nil {
			errs = append(errs, fmt.Errorf("bridge %s rule %s: %w", flow.bridge, flow.ruleID, err))
		}
	}
	return errors.Join(errs...)
}

// unheldPolicyFlows returns the flows whose entry (bridge, table, priority,
// canonical match) is empty or held only by flows carrying cookie: a flow
// whose entry another owner now holds is dropped, so a rollback restore
// never overwrites it. A flow whose entry cannot be read is dropped too,
// and the read errors are returned joined.
func (s *SDNService) unheldPolicyFlows(ctx context.Context, client ovs.ClientInterface, flows []policyFlow, policyID string) ([]policyFlow, error) {
	var kept []policyFlow
	var errs []error
	for _, flow := range flows {
		filter := fmt.Sprintf("table=%d", flow.mod.Table)
		if flow.mod.Match != "" {
			filter += "," + flow.mod.Match
		}
		installed, err := client.GetFlowStats(ctx, flow.bridge, filter)
		if err != nil {
			errs = append(errs, fmt.Errorf("read installed flows on bridge %s rule %s: %v", flow.bridge, flow.ruleID, err))
			continue
		}
		want := flowKey(flow)
		held := false
		for _, fl := range installed {
			if fl == nil || policyOwnsCookie(fl.Cookie, policyID) {
				continue
			}
			theirs := policyFlow{bridge: flow.bridge, mod: &ovs.FlowMod{Table: fl.Table, Priority: fl.Priority, Match: fl.Match}}
			if flowKey(theirs) == want {
				held = true
				break
			}
		}
		if !held {
			kept = append(kept, flow)
		}
	}
	return kept, errors.Join(errs...)
}

// policyOwnsCookie reports whether an installed flow's cookie, as the switch
// renders it (hex with or without 0x), belongs to policyID: one of its
// per-rule cookies (same bits above the low 16 as rule 0) or its legacy
// cookie.
func policyOwnsCookie(rendered string, policyID string) bool {
	v := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(rendered)), "0x")
	n, err := strconv.ParseUint(v, 16, 64)
	if err != nil {
		return false
	}
	return n>>16 == policyFlowCookie(policyID, 0)>>16 || n == legacyPolicyFlowCookie(policyID)
}

// removePolicyFlows deletes each flow by its exact table, priority and match
// (the key OFPFC_ADD replaces on); a strict delete also handles a rule with
// no match criteria, which a non-strict DeleteFlow refuses. It tries every
// flow and returns the flows whose delete failed, which may still be
// installed, with the joined errors.
func (s *SDNService) removePolicyFlows(ctx context.Context, client ovs.ClientInterface, flows []policyFlow) ([]policyFlow, error) {
	var failed []policyFlow
	var errs []error
	gone := &bridgeGone{client: client}
	for _, flow := range flows {
		if err := client.DeleteFlowStrict(ctx, flow.bridge, flow.mod); err != nil {
			// A bridge the switch confirms is gone took its flows with it.
			if gone.check(ctx, flow.bridge) {
				continue
			}
			failed = append(failed, flow)
			errs = append(errs, fmt.Errorf("bridge %s rule %s: %w", flow.bridge, flow.ruleID, err))
		}
	}
	return failed, errors.Join(errs...)
}

// bridgeGone answers whether a bridge is absent from the switch, listing the
// bridges at most once.
type bridgeGone struct {
	client ovs.ClientInterface
	listed bool
	names  map[string]bool
}

// check reports true only when the bridge list succeeds and lacks name.
func (g *bridgeGone) check(ctx context.Context, name string) bool {
	if !g.listed {
		g.listed = true
		bridges, err := g.client.ListBridges(ctx)
		if err != nil {
			return false
		}
		g.names = make(map[string]bool, len(bridges))
		for _, b := range bridges {
			if b != nil {
				g.names[b.Name] = true
			}
		}
	}
	return g.names != nil && !g.names[name]
}

// markPolicyError marks a stored policy "error" when its flows on the switch
// no longer match its record, and records pendingFlows as the flows that
// may still be installed beyond its enabled rules; a policy not stored is
// left alone.
func (s *SDNService) markPolicyError(policyID string, pendingFlows []policyFlow) error {
	s.mu.Lock()
	p, ok := s.policies[policyID]
	if !ok {
		s.mu.Unlock()
		return nil
	}
	p.status = "error"
	p.pendingFlows = pendingFlows
	p.updatedAt = time.Now()
	s.mu.Unlock()
	if err := s.savePolicies(); err != nil {
		return fmt.Errorf("persist policy %q: %w", policyID, err)
	}
	return nil
}

// policyResourceToPb converts a policyResource to a protobuf Policy message
func (s *SDNService) policyResourceToPb(id string, p *policyResource) *platformv1.Policy {
	policyType := platformv1.PolicyType_POLICY_TYPE_UNSPECIFIED
	switch p.policyType {
	case "acl":
		policyType = platformv1.PolicyType_POLICY_TYPE_ACL
	case "qos":
		policyType = platformv1.PolicyType_POLICY_TYPE_QOS
	case "nat":
		policyType = platformv1.PolicyType_POLICY_TYPE_NAT
	case "firewall":
		policyType = platformv1.PolicyType_POLICY_TYPE_FIREWALL
	case "routing":
		policyType = platformv1.PolicyType_POLICY_TYPE_ROUTING
	}

	policyStatus := platformv1.PolicyStatus_POLICY_STATUS_UNSPECIFIED
	switch p.status {
	case "active":
		policyStatus = platformv1.PolicyStatus_POLICY_STATUS_ACTIVE
	case "inactive":
		policyStatus = platformv1.PolicyStatus_POLICY_STATUS_INACTIVE
	case "error":
		policyStatus = platformv1.PolicyStatus_POLICY_STATUS_ERROR
	case "pending":
		policyStatus = platformv1.PolicyStatus_POLICY_STATUS_PENDING
	}

	return &platformv1.Policy{
		Id: id,
		Config: &platformv1.PolicyConfig{
			Name:        p.name,
			Description: p.description,
			Type:        policyType,
			Priority:    p.priority,
			Enabled:     p.enabled,
			Rules:       p.rules,
			Targets:     p.targets,
			Schedule:    p.schedule,
		},
		Status:    policyStatus,
		HitCount:  p.hitCount,
		ByteCount: p.byteCount,
		CreatedAt: timestamppb.New(p.createdAt),
		UpdatedAt: timestamppb.New(p.updatedAt),
	}
}

// findBridgeName looks up a bridge name from a bridge ID or name under a read lock.
// Returns the bridge name and true if found, or empty string and false if not
// found or if the OVS lookup failed.
func (s *SDNService) findBridgeName(id string) (string, bool) {
	name, found, _ := s.lookupBridgeName(context.Background(), id)
	return name, found
}

// lookupBridgeName is findBridgeName that tells a failed OVS lookup (an
// error) apart from a confirmed absence (false, nil).
func (s *SDNService) lookupBridgeName(ctx context.Context, id string) (string, bool, error) {
	s.mu.RLock()
	for name, res := range s.bridges {
		if res.id == id || name == id {
			s.mu.RUnlock()
			return name, true, nil
		}
	}
	s.mu.RUnlock()

	// Fall back to OVS so bridges created out-of-band (e.g. by an
	// upstream provisioner before the service started) are still
	// addressable for VLAN/Port operations.
	client := s.getOVSClient()
	if client == nil {
		return "", false, nil
	}
	ovsBridges, err := client.ListBridges(ctx)
	if err != nil {
		return "", false, err
	}
	for _, b := range ovsBridges {
		if b.UUID == id || b.Name == id {
			return b.Name, true, nil
		}
	}
	return "", false, nil
}

// untrackPort forgets a deleted port. An entry for a port re-created under the
// same name stays.
func (s *SDNService) untrackPort(port *ovs.Port) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if res := s.ports[port.Name]; res != nil && res.id == port.UUID {
		delete(s.ports, port.Name)
		delete(s.taps, port.Name)
	}
}

// tapIfindexKey is the external_ids key of a port whose TAP device this
// platform created. Its value is the device's interface index, which tells it
// from a later device of the same name.
const tapIfindexKey = "tp-tap-ifindex"

// createPortTAP creates the TAP device of a new port, brings it up and returns
// its interface index.
func (s *SDNService) createPortTAP(config *platformv1.PortConfig) (int, error) {
	name := config.GetName()
	// The index comes with the creation: a later look-up by name may find
	// a device that took the name since.
	index, err := s.netlinkManager.CreateTAPWithIndex(&netlink.TAPConfig{
		Name:       name,
		Owner:      0, // root
		Group:      0, // root
		MultiQueue: false,
		Persist:    true,
		MTU:        int(config.GetMtu()),
	})
	if err != nil {
		return 0, err
	}

	// Track TAP device under write lock
	s.mu.Lock()
	s.taps[name] = &tapResource{name: name, createdAt: time.Now()}
	s.mu.Unlock()

	// Non-fatal: best-effort TAP interface activation
	_ = s.netlinkManager.SetTAPUp(name)
	return index, nil
}

// tapCleanup is a TAP device this platform created that outlived, or may have
// outlived, its port. The port names the device and its interface index.
type tapCleanup struct {
	bridgeName string
	// bridgeID is how the request named the bridge.
	bridgeID string
	port     *ovs.Port
	// stored is the record as the switch keeps it; empty when it does not.
	stored string
}

// keepTAPCleanup records a device that is still to be deleted.
func (s *SDNService) keepTAPCleanup(cleanup tapCleanup) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tapCleanups == nil {
		s.tapCleanups = make(map[string]tapCleanup)
	}
	s.tapCleanups[cleanup.port.Name] = cleanup
}

// tapCleanupKeyPrefix and the name of a port are the other_config key of the
// switch that keeps the clean-up record of that port's TAP device. The record
// is on the switch and not on the bridge, so it outlives the bridge as well.
const tapCleanupKeyPrefix = "tp-tap-cleanup-"

// storedTAPCleanup is a tapCleanup as the switch keeps it.
type storedTAPCleanup struct {
	Bridge   string `json:"bridge"`
	BridgeID string `json:"bridge_id"`
	Port     string `json:"port"`
	Ifindex  string `json:"ifindex"`
	// Boot is the boot of the kernel that gave the index. The switch keeps
	// the record over a reboot, and the next kernel counts anew.
	Boot string `json:"boot"`
}

// storeTAPCleanup records on the switch a device that is to be deleted, so
// that a DeletePort after a restart of this process still finds it.
func storeTAPCleanup(ctx context.Context, client ovs.ClientInterface, cleanup *tapCleanup) error {
	value, err := json.Marshal(storedTAPCleanup{
		Bridge:   cleanup.bridgeName,
		BridgeID: cleanup.bridgeID,
		Port:     cleanup.port.UUID,
		Ifindex:  cleanup.port.ExternalIDs[tapIfindexKey],
		Boot:     kernelBootID(),
	})
	if err != nil {
		return err
	}
	cleanup.stored = string(value)
	return client.SetOVSOtherConfig(ctx, map[string]string{tapCleanupKeyPrefix + cleanup.port.Name: cleanup.stored})
}

// clearTAPCleanup removes the record of a device that is gone from the switch,
// unless a later record has its place. A record that stays does no harm: it
// names a device that is not there, and the next delete clears it.
func clearTAPCleanup(ctx context.Context, client ovs.ClientInterface, cleanup tapCleanup) {
	if cleanup.stored == "" {
		return
	}
	key := tapCleanupKeyPrefix + cleanup.port.Name
	if config, err := client.GetOVSOtherConfig(ctx); err == nil && config[key] == cleanup.stored {
		_ = client.DeleteOVSOtherConfig(ctx, []string{key})
	}
}

// kernelBootID identifies the running kernel; it is empty when the kernel does
// not tell.
func kernelBootID() string {
	id, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(id))
}

// names reports whether a request for a port of this bridge is for the port of
// the record.
func (c tapCleanup) names(bridgeName string, req *platformv1.DeletePortRequest) bool {
	onBridge := c.bridgeName == bridgeName || c.bridgeID == req.GetBridgeId()
	return onBridge && (c.port.Name == req.GetPortId() || c.port.UUID == req.GetPortId())
}

// pendingTAPCleanup finds the recorded device of the port a request names: in
// this process, or on the switch when an earlier process recorded it.
func (s *SDNService) pendingTAPCleanup(ctx context.Context, client ovs.ClientInterface, bridgeName string, req *platformv1.DeletePortRequest) (string, bool, error) {
	s.mu.RLock()
	for name, cleanup := range s.tapCleanups {
		if cleanup.names(bridgeName, req) {
			s.mu.RUnlock()
			return name, true, nil
		}
	}
	s.mu.RUnlock()

	config, err := client.GetOVSOtherConfig(ctx)
	if errors.Is(err, ovs.ErrNoOpenVSwitchRow) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	for key, value := range config {
		name, isCleanup := strings.CutPrefix(key, tapCleanupKeyPrefix)
		if !isCleanup {
			continue
		}
		var stored storedTAPCleanup
		if json.Unmarshal([]byte(value), &stored) != nil {
			continue // not written by this platform
		}
		cleanup := tapCleanup{bridgeName: stored.Bridge, bridgeID: stored.BridgeID, stored: value, port: &ovs.Port{
			UUID: stored.Port, Name: name, ExternalIDs: map[string]string{tapIfindexKey: stored.Ifindex}}}
		if stored.Boot != kernelBootID() {
			// That device ended with its kernel: no index is its own now.
			delete(cleanup.port.ExternalIDs, tapIfindexKey)
		}
		if !cleanup.names(bridgeName, req) {
			continue
		}
		s.mu.RLock()
		_, later := s.tapCleanups[name]
		s.mu.RUnlock()
		if later {
			continue // this process created a device of the name since
		}
		s.keepTAPCleanup(cleanup)
		return name, true, nil
	}
	return "", false, nil
}

// finishTAPCleanup deletes the recorded device of this name, if there is one.
// The record goes with the device: after an error, or while a port has the
// device, it stays.
func (s *SDNService) finishTAPCleanup(ctx context.Context, client ovs.ClientInterface, name string) error {
	s.mu.RLock()
	cleanup, pending := s.tapCleanups[name]
	s.mu.RUnlock()
	if !pending {
		return nil
	}
	gone, err := s.removeDetachedTAP(ctx, client, cleanup.port)
	if err != nil || !gone {
		return err
	}
	s.mu.Lock()
	if s.tapCleanups[name].port == cleanup.port {
		delete(s.tapCleanups, name)
		delete(s.taps, name)
	}
	s.mu.Unlock()
	clearTAPCleanup(ctx, client, cleanup)
	return nil
}

// tapRollbackTimeout bounds the switch calls that undo a failed AddPort.
const tapRollbackTimeout = 10 * time.Second

// rollbackTAPPort undoes an AddPort of a TAP port that did not succeed. The
// switch may have committed the port all the same, so the device goes only
// after the switch confirmed that the port is not there. Until then the
// device stays recorded, and DeletePort finishes the rollback.
func (s *SDNService) rollbackTAPPort(ctx context.Context, client ovs.ClientInterface, cleanup tapCleanup) error {
	// The request's end may be what failed the add.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), tapRollbackTimeout)
	defer cancel()

	s.keepTAPCleanup(cleanup)
	name := cleanup.port.Name
	port, err := client.GetPort(ctx, name)
	if err == nil && port.ExternalIDs[tapIfindexKey] == cleanup.port.ExternalIDs[tapIfindexKey] {
		err = client.DeletePortByUUID(ctx, cleanup.bridgeName, port.UUID)
	}
	if err != nil && !errors.Is(err, ovs.ErrPortNotFound) && !errors.Is(err, ovs.ErrBridgeNotFound) {
		return fmt.Errorf("the TAP device stays until the port is deleted: %w", err)
	}
	// Another port may have the name, and with it the device: the device and
	// its record stay until that port is gone.
	return s.finishTAPCleanup(ctx, client, name)
}

// removeDetachedTAP is removeTAP for a device that may carry a new port: such
// a device stays.
func (s *SDNService) removeDetachedTAP(ctx context.Context, client ovs.ClientInterface, port *ovs.Port) (bool, error) {
	if _, err := client.GetPort(ctx, port.Name); err == nil {
		return false, nil
	} else if !errors.Is(err, ovs.ErrPortNotFound) {
		return false, err
	}
	return s.removeTAP(port)
}

// removeTAP deletes the TAP device this platform created for a port, and
// reports whether that device is gone. A device that replaced it stays.
func (s *SDNService) removeTAP(port *ovs.Port) (bool, error) {
	tap, err := s.netlinkManager.GetTAP(port.Name)
	if isLinkNotFound(err) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if strconv.Itoa(tap.Index) != port.ExternalIDs[tapIfindexKey] {
		return true, nil
	}
	if err := s.netlinkManager.DeleteTAPByIndex(port.Name, tap.Index); err != nil && !isLinkNotFound(err) {
		return false, err
	}
	return true, nil
}

// isLinkNotFound reports whether netlink answered that a device does not exist.
func isLinkNotFound(err error) bool {
	var netlinkErr *netlink.NetlinkError
	return errors.As(err, &netlinkErr) && netlinkErr.Type == netlink.ErrorTypeNotFound
}

// resolvePortName finds the name of a port on the given bridge by UUID or name.
func (s *SDNService) resolvePortName(ctx context.Context, bridgeID, portID string) (string, bool, error) {
	if s.getOVSClient() == nil {
		return "", false, errOVSUnavailable
	}
	bridgeName, found, err := s.lookupBridgeName(ctx, bridgeID)
	if err != nil {
		return "", false, ovsCallError("failed to look up the bridge", err)
	}
	if !found {
		return "", false, nil
	}
	port, err := s.resolvePort(ctx, bridgeName, portID)
	if err != nil || port == nil {
		return "", false, err
	}
	return port.Name, true, nil
}

// resolvePort finds a port on the named bridge by UUID or name; nil when the
// bridge does not have it. The port cache never answers: a port removed or
// re-created outside this process would still be there. The live bridge decides.
func (s *SDNService) resolvePort(ctx context.Context, bridgeName, portID string) (*ovs.Port, error) {
	client := s.getOVSClient()
	if client == nil {
		return nil, errOVSUnavailable
	}
	ovsPorts, err := client.ListPorts(ctx, bridgeName)
	if errors.Is(err, ovs.ErrBridgeNotFound) {
		return nil, nil // the bridge is gone, and its ports with it
	}
	if err != nil {
		// A failed lookup is not absence: never answer NotFound for it.
		return nil, ovsCallError("failed to list the bridge's ports", err)
	}
	listed := make(map[string]bool, len(ovsPorts))
	for _, p := range ovsPorts {
		if p == nil {
			continue
		}
		if p.UUID == portID || p.Name == portID {
			return p, nil
		}
		listed[p.UUID] = true
	}
	// The OVS client skips a Port row it fails to read and still answers
	// with a nil error. Absence is only proven when every port the bridge
	// carries was read.
	ovsBridge, err := client.GetBridge(ctx, bridgeName)
	if errors.Is(err, ovs.ErrBridgeNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, ovsCallError("failed to look up the bridge's ports", err)
	}
	if ovsBridge == nil {
		return nil, nil
	}
	for _, uuid := range ovsBridge.Ports {
		if !listed[uuid] {
			return nil, ovsCallError("failed to read every port on the bridge",
				fmt.Errorf("port %s on bridge %s could not be read", uuid, bridgeName))
		}
	}
	return nil, nil
}

// FindPortBridge looks up the bridge ID associated with a port by port ID or name.
// Returns the bridge ID and true if found, or empty string and false if not found.
func (s *SDNService) FindPortBridge(portID string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for name, res := range s.ports {
		if res.id == portID || name == portID {
			return res.bridgeID, true
		}
	}
	return "", false
}

// getOVSClient returns the OVS client reference.
// The OVS client handles lazy connection internally: operations
// establish or re-establish the connection transparently on first use.
func (s *SDNService) getOVSClient() ovs.ClientInterface {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ovsClient
}

// errOVSUnavailable answers a call that needs Open vSwitch on a service
// built without an OVS client (no socket path configured): Unavailable,
// REST 503, never a nil-interface panic that drops the connection (#2043).
var errOVSUnavailable = status.Error(codes.Unavailable, "sdn: Open vSwitch is not configured on this host")

// ovsCallError maps an OVS call failure to a gRPC status: a failed connect
// (no socket, connection refused) is Unavailable, anything else Internal.
func ovsCallError(msg string, err error) error {
	if errors.Is(err, ovs.ErrConnectionFailed) || errors.Is(err, ovs.ErrConnectionClosed) {
		return status.Errorf(codes.Unavailable, "%s: %v", msg, err)
	}
	return status.Errorf(codes.Internal, "%s: %v", msg, err)
}

// vlanRollbackTimeout bounds the switch calls that undo a failed CreateVLAN.
const vlanRollbackTimeout = 10 * time.Second

// setPortVLANs gives every port the VLAN tag. When one port fails, the ports
// before it get back the tag they had, and the error names each port that
// could not be put back.
func setPortVLANs(ctx context.Context, client ovs.ClientInterface, ports []string, tag int64) error {
	previous := make([]int64, 0, len(ports))
	for _, portName := range ports {
		var before int64
		port, err := client.GetPort(ctx, portName)
		if err == nil {
			before = port.Tag
			err = client.SetPortVLAN(ctx, portName, tag)
		}
		if err != nil {
			msg := "failed to set VLAN on port " + portName
			if kept := restorePortVLANs(ctx, client, ports[:len(previous)], previous); len(kept) > 0 {
				msg += fmt.Sprintf(" (VLAN %d is still set on %s)", tag, strings.Join(kept, ", "))
			}
			if errors.Is(err, ovs.ErrPortNotFound) {
				return status.Errorf(codes.NotFound, "%s: %v", msg, err)
			}
			return ovsCallError(msg, err)
		}
		previous = append(previous, before)
	}
	return nil
}

// restorePortVLANs sets each port back to its previous tag, last port first,
// and returns the ports it could not set back.
func restorePortVLANs(ctx context.Context, client ovs.ClientInterface, ports []string, previous []int64) []string {
	// The request's end may be what failed the call.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), vlanRollbackTimeout)
	defer cancel()

	var kept []string
	for i := len(ports) - 1; i >= 0; i-- {
		if err := client.SetPortVLAN(ctx, ports[i], previous[i]); err != nil {
			kept = append(kept, ports[i])
		}
	}
	return kept
}

// Helper conversion functions

func (s *SDNService) ovsBridgeToPb(ovsBridge *ovs.Bridge) *platformv1.Bridge {
	// Look up stored MTU from bridge resource (RLock must be held by caller
	// or this is called from a context where the map is not being mutated).
	var mtu uint32
	s.mu.RLock()
	if res, ok := s.bridges[ovsBridge.Name]; ok {
		mtu = res.mtu
	}
	s.mu.RUnlock()

	return &platformv1.Bridge{
		Id: ovsBridge.UUID,
		Config: &platformv1.BridgeConfig{
			Name:       ovsBridge.Name,
			Type:       platformv1.BridgeType_BRIDGE_TYPE_OVS,
			DatapathId: ovsBridge.UUID,
			StpEnabled: ovsBridge.STP,
			Mtu:        mtu,
			Options:    ovsBridge.OtherConfig,
			Labels:     ovsBridge.ExternalIDs,
		},
		Status:    platformv1.BridgeStatus_BRIDGE_STATUS_UP,
		CreatedAt: timestamppb.New(time.Now()), // OVS doesn't track creation time
		UpdatedAt: timestamppb.New(time.Now()),
	}
}

func (s *SDNService) ovsPortToPb(ovsPort *ovs.Port, bridgeID string, portStatus platformv1.PortStatus) *platformv1.Port {
	return &platformv1.Port{
		Id:       ovsPort.UUID,
		BridgeId: bridgeID,
		Config: &platformv1.PortConfig{
			Name:   ovsPort.Name,
			Type:   platformv1.PortType_PORT_TYPE_INTERNAL,
			Vlan:   uint32(ovsPort.Tag),
			Labels: ovsPort.ExternalIDs,
		},
		Status:    portStatus,
		CreatedAt: timestamppb.New(time.Now()),
		UpdatedAt: timestamppb.New(time.Now()),
	}
}

// portAdminStatus maps an OVSDB Interface admin_state to the port status it
// reports. A state OVS has not recorded yet is PORT_STATUS_UNSPECIFIED.
var portAdminStatus = map[string]platformv1.PortStatus{
	"up":   platformv1.PortStatus_PORT_STATUS_UP,
	"down": platformv1.PortStatus_PORT_STATUS_DOWN,
}

// portStatus reads a port's status from the admin_state of its interface,
// the column SetPortState writes. A port with no interface of its own name
// (a bond) has no single state and is PORT_STATUS_UNSPECIFIED.
func (s *SDNService) portStatus(ctx context.Context, client ovs.ClientInterface, portName string) (platformv1.PortStatus, error) {
	iface, err := client.GetInterface(ctx, portName)
	if errors.Is(err, ovs.ErrPortNotFound) {
		return platformv1.PortStatus_PORT_STATUS_UNSPECIFIED, nil
	}
	if err != nil {
		return platformv1.PortStatus_PORT_STATUS_UNSPECIFIED, status.Error(codes.Internal, fmt.Sprintf("failed to read port state: %v", err))
	}
	return portAdminStatus[iface.AdminState], nil
}

func (s *SDNService) ovsFlowToPb(ovsFlow *ovs.Flow, bridgeID string) *platformv1.Flow {
	return &platformv1.Flow{
		Id: ovs.FlowIDPrefix + ovsFlow.Cookie,
		Config: &platformv1.FlowConfig{
			BridgeId:    bridgeID,
			Table:       flowTableFromNumber(ovsFlow.Table),
			Priority:    uint32(ovsFlow.Priority),
			Match:       ovsMatchToPb(ovsFlow.Match),
			Actions:     ovsActionsToPb(ovsFlow.Actions),
			IdleTimeout: uint32(ovsFlow.IdleAge),
			HardTimeout: uint32(ovsFlow.HardAge),
		},
		Stats: &platformv1.FlowStats{
			PacketCount:     uint64(ovsFlow.PacketCount),
			ByteCount:       uint64(ovsFlow.ByteCount),
			DurationSeconds: uint32(ovsFlow.Duration),
		},
		CreatedAt: timestamppb.New(time.Now()),
	}
}

// pbToOvsFlowMod encodes a flow to install. The drop table is refused: its
// number is OFPTT_ALL (OpenFlow 1.3 §7.2.2), which no flow can be in.
func (s *SDNService) pbToOvsFlowMod(config *platformv1.FlowConfig) (*ovs.FlowMod, error) {
	if config.GetTable() == platformv1.FlowTable_FLOW_TABLE_DROP {
		return nil, ErrUnencodableFlow{Field: "table", Reason: "no flow can be installed in the drop table; use a drop action"}
	}
	table, err := flowTableNumber(config.GetTable())
	if err != nil {
		return nil, err
	}
	match, actions, err := flowConfigToOVSTerms(config, table)
	if err != nil {
		return nil, err
	}
	return &ovs.FlowMod{
		Table:       table,
		Priority:    int(config.GetPriority()),
		Match:       match,
		Actions:     actions,
		IdleTimeout: int(config.GetIdleTimeout()),
		HardTimeout: int(config.GetHardTimeout()),
	}, nil
}

// =============================================================================
// Zone Service wiring
// =============================================================================

// WithZoneService sets the zone service on the SDNService.
func (s *SDNService) WithZoneService(svc gateway.ZoneService) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.zoneSvc = svc
}

// requireZoneService returns a gRPC error when the zone service is unavailable.
func (s *SDNService) requireZoneService() error {
	if s.zoneSvc == nil {
		return status.Error(codes.FailedPrecondition, "zone service is not available")
	}
	return nil
}

// =============================================================================
// Network Zone gRPC Implementations
// =============================================================================

// CreateNetworkZone creates a new SDN network trust zone.
func (s *SDNService) CreateNetworkZone(
	ctx context.Context,
	req *platformv1.CreateNetworkZoneRequest,
) (*platformv1.CreateNetworkZoneResponse, error) {
	if err := s.requireZoneService(); err != nil {
		return nil, err
	}
	if req.GetConfig() == nil {
		return nil, status.Error(codes.InvalidArgument, "zone config is required")
	}
	if err := sdnCheckZoneOffset(req.GetConfig()); err != nil {
		return nil, err
	}
	cfg := sdnProtoToZoneConfig(req.GetConfig())
	rec, restartRequired, err := s.zoneSvc.Create(ctx, cfg)
	if err != nil {
		return nil, sdnMapZoneError(err)
	}
	pz := sdnZoneRecordToProto(rec)
	pz.RestartRequired = restartRequired
	return &platformv1.CreateNetworkZoneResponse{
		Zone: pz,
	}, nil
}

// UpdateNetworkZone updates an existing SDN network trust zone.
func (s *SDNService) UpdateNetworkZone(
	ctx context.Context,
	req *platformv1.UpdateNetworkZoneRequest,
) (*platformv1.UpdateNetworkZoneResponse, error) {
	if err := s.requireZoneService(); err != nil {
		return nil, err
	}
	if req.GetName() == "" {
		return nil, status.Error(codes.InvalidArgument, "zone name is required")
	}
	if err := sdnCheckZoneOffset(req.GetConfig()); err != nil {
		return nil, err
	}
	var cfg zone.ZoneConfig
	if req.GetConfig() != nil {
		cfg = sdnProtoToZoneConfig(req.GetConfig())
	}
	cfg.Name = zone.Zone(req.GetName())
	rec, restartRequired, err := s.zoneSvc.Update(ctx, zone.Zone(req.GetName()), cfg)
	if err != nil {
		return nil, sdnMapZoneError(err)
	}
	pz := sdnZoneRecordToProto(rec)
	pz.RestartRequired = restartRequired
	return &platformv1.UpdateNetworkZoneResponse{
		Zone: pz,
	}, nil
}

// DeleteNetworkZone deletes an SDN network trust zone.
func (s *SDNService) DeleteNetworkZone(
	ctx context.Context,
	req *platformv1.DeleteNetworkZoneRequest,
) (*platformv1.DeleteNetworkZoneResponse, error) {
	if err := s.requireZoneService(); err != nil {
		return nil, err
	}
	if req.GetName() == "" {
		return nil, status.Error(codes.InvalidArgument, "zone name is required")
	}
	restartRequired, err := s.zoneSvc.Delete(ctx, zone.Zone(req.GetName()))
	if err != nil {
		return nil, sdnMapZoneError(err)
	}
	return &platformv1.DeleteNetworkZoneResponse{
		RestartRequired: restartRequired,
	}, nil
}

// ListNetworkZones lists SDN network trust zones, optionally filtered by lifecycle role.
func (s *SDNService) ListNetworkZones(
	ctx context.Context,
	req *platformv1.ListNetworkZonesRequest,
) (*platformv1.ListNetworkZonesResponse, error) {
	if err := s.requireZoneService(); err != nil {
		return nil, err
	}
	recs, err := s.zoneSvc.List(ctx, zone.LifecycleRole(req.GetLifecycleRole()))
	if err != nil {
		return nil, status.Errorf(codes.Internal, "list zones: %v", err)
	}
	zones := make([]*platformv1.NetworkZone, 0, len(recs))
	for _, r := range recs {
		zones = append(zones, sdnZoneRecordToProto(r))
	}
	return &platformv1.ListNetworkZonesResponse{
		Zones: zones,
	}, nil
}

// =============================================================================
// Zone proto helpers (daemon-local copies; mirrors grpc.SDNGRPCService helpers)
// =============================================================================

// sdnCheckZoneOffset answers an offset above an environment block with
// InvalidArgument and the offset as given.
func sdnCheckZoneOffset(p *platformv1.NetworkZoneConfig) error {
	if err := checkZoneOffset(uint64(p.GetOffset())); err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	return nil
}

// sdnProtoToZoneConfig converts a protobuf NetworkZoneConfig to a zone.ZoneConfig.
// The caller has checked the offset with sdnCheckZoneOffset.
func sdnProtoToZoneConfig(p *platformv1.NetworkZoneConfig) zone.ZoneConfig {
	cfg := zone.ZoneConfig{
		Name:            zone.Zone(p.GetName()),
		Offset:          zone.Offset(p.GetOffset()),
		InternetIngress: p.GetInternetIngress(),
		Services:        p.GetServices(),
		Isolate:         p.GetIsolate(),
		OOB:             p.GetOob(),
		LifecycleRole:   zone.LifecycleRole(p.GetLifecycleRole()),
		Omit:            p.GetOmit(),
	}
	for _, c := range p.GetPortClasses() {
		cfg.PortClasses = append(cfg.PortClasses, zone.PortClass(c))
	}
	for _, z := range p.GetIsolateFrom() {
		cfg.IsolateFrom = append(cfg.IsolateFrom, zone.Zone(z))
	}
	for _, pt := range p.GetAllowTo() {
		cfg.AllowTo = append(cfg.AllowTo, zone.ZonePath{
			Zone:     zone.Zone(pt.GetZone()),
			Services: pt.GetServices(),
		})
	}
	if pa := p.GetPrivilegedAccess(); pa != nil {
		cfg.PrivilegedAccess = &zone.PrivilegedAccess{
			Reason:     pa.GetReason(),
			ApprovedBy: pa.GetApprovedBy(),
		}
	}
	return cfg
}

// sdnZoneRecordToProto converts a gateway.ZoneRecord to a platformv1.NetworkZone.
func sdnZoneRecordToProto(r *gateway.ZoneRecord) *platformv1.NetworkZone {
	isolateFrom := make([]string, 0, len(r.Config.IsolateFrom))
	for _, z := range r.Config.IsolateFrom {
		isolateFrom = append(isolateFrom, string(z))
	}
	allowTo := make([]*platformv1.NetworkZonePath, 0, len(r.Config.AllowTo))
	for _, p := range r.Config.AllowTo {
		allowTo = append(allowTo, &platformv1.NetworkZonePath{
			Zone:     string(p.Zone),
			Services: p.Services,
		})
	}
	portClasses := make([]string, 0, len(r.Config.PortClasses))
	for _, c := range r.Config.PortClasses {
		portClasses = append(portClasses, string(c))
	}
	out := &platformv1.NetworkZone{
		Config: &platformv1.NetworkZoneConfig{
			Name:            string(r.Config.Name),
			Offset:          uint32(r.Config.Offset),
			PortClasses:     portClasses,
			InternetIngress: r.Config.InternetIngress,
			IsolateFrom:     isolateFrom,
			AllowTo:         allowTo,
			Services:        r.Config.Services,
			Isolate:         r.Config.Isolate,
			Oob:             r.Config.OOB,
			LifecycleRole:   string(r.Config.LifecycleRole),
			Omit:            r.Config.Omit,
		},
		CreatedAt: timestamppb.New(r.CreatedAt),
		UpdatedAt: timestamppb.New(r.UpdatedAt),
	}
	if pa := r.Config.PrivilegedAccess; pa != nil {
		out.Config.PrivilegedAccess = &platformv1.NetworkZonePrivilegedAccess{
			Reason:     pa.Reason,
			ApprovedBy: pa.ApprovedBy,
		}
	}
	if n := r.NumberingView(); n != nil {
		out.Numbering = &platformv1.NetworkZoneNumbering{
			Vlan:    uint32(n.VLAN),
			Subnet4: n.Subnet4,
			Subnet6: n.Subnet6,
			Gateway: n.Gateway,
		}
	}
	return out
}

// sdnMapZoneError maps gateway zone errors to gRPC status errors.
func sdnMapZoneError(err error) error {
	switch err.(type) {
	case gateway.ErrZoneNotFound:
		return status.Error(codes.NotFound, err.Error())
	case gateway.ErrZoneAlreadyExists:
		return status.Error(codes.AlreadyExists, err.Error())
	case gateway.ErrZoneValidation:
		return status.Error(codes.InvalidArgument, err.Error())
	default:
		return status.Errorf(codes.Internal, "zone operation: %v", err)
	}
}
