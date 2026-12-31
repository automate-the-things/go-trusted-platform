/**
 * Gateway Service Types
 *
 * Types for multi-mode gateway operations including BGP and IPAM.
 * Based on pkg/api/grpc/proto/gateway.proto
 */

// =============================================================================
// Enums
// =============================================================================

/**
 * Gateway mode
 */
export type GatewayMode =
  | 'UNSPECIFIED'
  | 'OVERLAY'
  | 'EDGE'
  | 'TRANSIT';

// =============================================================================
// Data Types
// =============================================================================

/**
 * Gateway status
 */
export interface GatewayStatus {
  /** Gateway ID */
  id: string;
  /** Node ID */
  nodeId: string;
  /** Active modes (bitmask) */
  modes: number;
  /** Tier (backbone, datacenter, coordinator) */
  tier?: string;
  /** Uptime in seconds */
  uptimeSeconds: number;
  /** Whether healthy */
  healthy: boolean;
  /** Start timestamp */
  startedAt: string;
}

/**
 * BGP peer information
 */
export interface BGPPeer {
  /** Peer address */
  address: string;
  /** Autonomous System Number */
  asn: number;
  /** Peer state */
  state: string;
  /** Description */
  description?: string;
  /** Prefixes received */
  prefixesReceived: number;
  /** Prefixes sent */
  prefixesSent: number;
  /** Uptime */
  uptime?: string;
}

/**
 * BGP status
 */
export interface BGPStatus {
  /** Local ASN */
  localAsn: number;
  /** Router ID */
  routerId: string;
  /** Peer count */
  peerCount: number;
  /** Established peers */
  establishedPeers: number;
  /** Prefixes announced */
  prefixesAnnounced: number;
  /** Whether running */
  running: boolean;
}

/**
 * Announced prefix
 */
export interface AnnouncedPrefix {
  /** Prefix (CIDR) */
  prefix: string;
  /** Next hop */
  nextHop: string;
  /** Announcement timestamp */
  announcedAt: string;
}

/**
 * IPAM pool
 */
export interface IPAMPool {
  /** Pool ID */
  id: string;
  /** CIDR */
  cidr: string;
  /** Gateway address */
  gateway?: string;
  /** Total addresses */
  total: number;
  /** Allocated addresses */
  allocated: number;
  /** Available addresses */
  available: number;
  /** Prefixes (CIDR) that are never allocatable; the gateway is always reserved */
  reserved?: string[];
  /** First address of the dynamic allocation window (whole CIDR when unset) */
  rangeStart?: string;
  /** Last address of the dynamic allocation window (whole CIDR when unset) */
  rangeEnd?: string;
}

/**
 * IP allocation
 */
export interface IPAllocation {
  /** IP address */
  ip: string;
  /** Pool ID */
  poolId: string;
  /** Device ID */
  deviceId?: string;
  /** Hostname */
  hostname?: string;
  /** Allocation timestamp */
  allocatedAt: string;
  /** Expiration timestamp */
  expiresAt?: string;
}

// =============================================================================
// Request Types
// =============================================================================

/**
 * Get gateway status request
 */
export interface GetGatewayStatusRequest {}

/**
 * Set gateway mode request
 */
export interface SetGatewayModeRequest {
  /** Modes (bitmask) */
  modes: number;
}

/**
 * Get BGP status request
 */
export interface GetBGPStatusRequest {}

/**
 * List BGP peers request
 */
export interface ListBGPPeersRequest {}

/**
 * Announce prefix request
 */
export interface AnnouncePrefixRequest {
  /** Prefix (CIDR) */
  prefix: string;
  /** Next hop */
  nextHop?: string;
}

/**
 * Withdraw prefix request
 */
export interface WithdrawPrefixRequest {
  /** Prefix (CIDR) */
  prefix: string;
}

/**
 * List announced prefixes request
 */
export interface ListAnnouncedPrefixesRequest {}

/**
 * List IPAM pools request
 */
export interface ListIPAMPoolsRequest {}

/**
 * Allocate IP request
 */
export interface AllocateIPRequest {
  /** Pool ID */
  poolId: string;
  /** Device ID */
  deviceId?: string;
  /** Hostname */
  hostname?: string;
}

/**
 * Release IP request
 */
export interface ReleaseIPRequest {
  /** IP address */
  ip: string;
}

/**
 * List allocations request
 */
export interface ListAllocationsRequest {
  /** Pool ID (empty for all) */
  poolId?: string;
}

// =============================================================================
// Response Types
// =============================================================================

/**
 * Operation status
 */
export interface GatewayOperationStatus {
  /** Whether succeeded */
  success: boolean;
  /** Status message */
  message: string;
  /** Error details */
  error?: {
    code: string;
    message: string;
    metadata?: Record<string, string>;
  };
}

/**
 * Get gateway status response
 */
export interface GetGatewayStatusResponse {
  /** Gateway status */
  status: GatewayStatus;
}

/**
 * Set gateway mode response
 */
export interface SetGatewayModeResponse {
  /** Operation status */
  status: GatewayOperationStatus;
  /** Updated gateway status */
  gatewayStatus?: GatewayStatus;
}

/**
 * Get BGP status response
 */
export interface GetBGPStatusResponse {
  /** BGP status */
  status: BGPStatus;
}

/**
 * List BGP peers response
 */
export interface ListBGPPeersResponse {
  /** BGP peers */
  peers: BGPPeer[];
}

/**
 * Announce prefix response
 */
export interface AnnouncePrefixResponse {
  /** Operation status */
  status: GatewayOperationStatus;
}

/**
 * Withdraw prefix response
 */
export interface WithdrawPrefixResponse {
  /** Operation status */
  status: GatewayOperationStatus;
}

/**
 * List announced prefixes response
 */
export interface ListAnnouncedPrefixesResponse {
  /** Announced prefixes */
  prefixes: AnnouncedPrefix[];
}

/**
 * List IPAM pools response
 */
export interface ListIPAMPoolsResponse {
  /** IPAM pools */
  pools: IPAMPool[];
}

/**
 * Allocate IP response
 */
export interface AllocateIPResponse {
  /** Operation status */
  status: GatewayOperationStatus;
  /** Allocation */
  allocation?: IPAllocation;
}

/**
 * Release IP response
 */
export interface ReleaseIPResponse {
  /** Operation status */
  status: GatewayOperationStatus;
}

/**
 * List allocations response
 */
export interface ListAllocationsResponse {
  /** Allocations */
  allocations: IPAllocation[];
}

// =============================================================================
// IPAM pool CRUD (/api/v1/sdn/gateway/ipam/pools)
// =============================================================================

/**
 * An IPAM pool as the pool CRUD surface answers it
 * (pkg/webservice/v1/rest/gateway/ipam.go IPAMPoolResponse). The wire is
 * snake_case; the SDK maps it to these camelCase names.
 */
export interface IPAMPoolRecord {
  /** Pool ID */
  id: string;
  /** Pool name */
  name: string;
  /** Pool CIDR */
  cidr: string;
  /** Gateway address */
  gateway?: string;
  /** SDN zone */
  zone?: string;
  /** Description */
  description?: string;
  /** Total addresses */
  total: number;
  /** Allocated addresses */
  allocated: number;
  /** Available addresses */
  available: number;
  /** Default lease duration, in nanoseconds */
  defaultLeaseDurationNanos?: number;
  /** Inactivity timeout, in nanoseconds */
  inactivityTimeoutNanos?: number;
  /** Never-allocatable prefixes */
  reserved?: string[];
  /** First address of dynamic allocation */
  rangeStart?: string;
  /** Last address of dynamic allocation */
  rangeEnd?: string;
  /** Creation time (RFC 3339) */
  createdAt?: string;
  /** Last update time (RFC 3339) */
  updatedAt?: string;
}

/** The pool fields that both createIPAMPool and updateIPAMPool take. */
interface IPAMPoolMutableFields {
  /** Gateway address */
  gateway?: string;
  /** SDN zone */
  zone?: string;
  /** Description */
  description?: string;
  /** Default lease duration, in nanoseconds */
  defaultLeaseDurationNanos?: number;
  /** Inactivity timeout, in nanoseconds */
  inactivityTimeoutNanos?: number;
  /** Never-allocatable prefixes; [] clears them on update */
  reserved?: string[];
  /** First address of dynamic allocation; '' clears it on update */
  rangeStart?: string;
  /** Last address of dynamic allocation; '' clears it on update */
  rangeEnd?: string;
}

/**
 * Body of createIPAMPool. The server refuses a pool without a name or a
 * CIDR.
 */
export interface IPAMPoolCreateRequest extends IPAMPoolMutableFields {
  /** Pool ID; the server assigns one when omitted */
  id?: string;
  /** Pool name */
  name: string;
  /** Pool CIDR; it cannot change after creation */
  cidr: string;
}

/**
 * Body of updateIPAMPool. The server keeps every field the request omits,
 * so the SDK sends only the fields set here. An empty `reserved` list
 * clears the pool's reserved prefixes, and an empty `rangeStart` or
 * `rangeEnd` clears that bound.
 *
 * A pool's ID and CIDR are fixed at creation: the types refuse them here,
 * because the server ignores them in an update body.
 */
export interface IPAMPoolUpdateRequest extends IPAMPoolMutableFields {
  /** Pool name */
  name?: string;
  id?: never;
  cidr?: never;
}

/**
 * Answer to deleteIPAMPool (IPAMActionResponse on the wire).
 */
export interface IPAMPoolActionResponse {
  /** ID of the resource acted on */
  resourceId: string;
  /** Type of the resource acted on */
  resourceType: string;
  /** Action performed */
  action: string;
  /** Whether it succeeded */
  success: boolean;
  /** Message */
  message?: string;
}

// =============================================================================
// Load balancer (/api/v1/sdn/gateway/lb)
// =============================================================================

/**
 * One load-balanced endpoint behind a VIP. The wire of the load balancer
 * types is snake_case (pkg/api/rest/gateway_lb_handlers.go); the SDK maps it
 * to these camelCase names.
 */
export interface LBBackend {
  /** Backend address */
  address: string;
  /** Backend port, 1-65535 */
  port: number;
  /** Relative weight; absent when the backend has none */
  weight?: number;
}

/**
 * Body of addVIP
 */
export interface AddVIPRequest {
  /** Virtual address */
  address: string;
  /** Virtual port, 1-65535 */
  port: number;
  /** Transport protocol, such as 'tcp' or 'udp' */
  protocol: string;
  /** Balancing algorithm; the server chooses one when omitted */
  algorithm?: string;
  /** The endpoints behind the VIP */
  backends: LBBackend[];
}

/**
 * One backend and its probed health
 */
export interface LBBackendStatus {
  /** The backend */
  backend: LBBackend;
  /** Whether the last health probe succeeded */
  healthy: boolean;
}

/**
 * One VIP and its datapath state
 */
export interface LBVIP {
  /** Virtual address */
  address: string;
  /** Virtual port */
  port: number;
  /** Transport protocol */
  protocol: string;
  /** Balancing algorithm */
  algorithm: string;
  /** Conntrack zone of the VIP's flows */
  ctZone: number;
  /** OpenFlow group that selects the backend */
  groupId: number;
  /** The backends and their health */
  backends: LBBackendStatus[];
}

/**
 * Answer to listVIPs
 */
export interface ListVIPsResponse {
  /** The VIPs */
  vips: LBVIP[];
  /** Number of VIPs */
  count: number;
  /** Time of the answer (RFC 3339) */
  timestamp: string;
}

/**
 * Answer to getLBStatus: the health of the load balancer service
 */
export interface LBStatus {
  /** Whether the load balancer runs */
  active: boolean;
  /** Number of VIPs */
  vipCount: number;
  /** Number of backends whose probe succeeds */
  healthyBackends: number;
  /** Number of backends */
  totalBackends: number;
  /** Time of the last reconcile (RFC 3339); absent before the first one */
  lastReconcile?: string;
  /** Time of the answer (RFC 3339) */
  timestamp: string;
}

// =============================================================================
// Flow measurement and datapath counters (/api/v1/sdn/gateway/perf)
// =============================================================================

/**
 * Body of getPerfFlows. The server chooses the value of a field that is left
 * out.
 */
export interface PerfFlowsRequest {
  /** Number of flows to install, 1-100000; 1000 when omitted */
  count?: number;
  /** Install the flows as one batch, not one by one; one by one when omitted */
  batch?: boolean;
  /** Bridge to measure; the server's own bridge when omitted */
  bridge?: string;
}

/**
 * Answer to getPerfFlows: the result of one flow-programming run
 * (pkg/api/rest/gateway_perf_handlers.go PerfFlowsResponse).
 */
export interface PerfFlowsResult {
  /** Number of flows the run installed */
  installed: number;
  /** Time the install took, in nanoseconds */
  durationNs: number;
  /** Flows installed per second */
  flowsPerSecond: number;
  /** Whether the flows were installed as one batch */
  batched: boolean;
  /** The bridge that was measured */
  bridge: string;
}

/**
 * Answer to getPerfDatapath: the flow-table counters of the datapath
 * (pkg/api/rest/gateway_perf_handlers.go PerfDatapathResponse).
 */
export interface PerfDatapath {
  /** Packets that matched a datapath flow */
  hits: number;
  /** Packets that matched no datapath flow */
  misses: number;
  /** Packets dropped before they reached userspace */
  lost: number;
  /** Number of flows offloaded to hardware */
  offloadedFlowCount: number;
  /** Whether hardware offload is on */
  hwOffloadEnabled: boolean;
  /** Datapath type of the bridge */
  datapathType: string;
  /** The bridge the counters are for */
  bridge: string;
}

/**
 * Answer to getPerfConntrack: a summary of the connection tracking table
 */
export interface PerfConntrack {
  /** Number of tracked connections */
  totalEntries: number;
  /** Number of tracked connections by conntrack zone */
  perZone: Record<string, number>;
}

// =============================================================================
// Telemetry snapshots (#594)
// =============================================================================

/**
 * One gateway's telemetry snapshot: what its services actually programmed,
 * as the control plane caches it.
 *
 * Field names are snake_case because this surface serialises the Go
 * `gwstate.Snapshot` struct directly rather than going through protojson's
 * camelCase mapping. A section a gateway does not run is **absent**, never
 * an empty object — so `undefined` means "not running", not "running and
 * empty".
 */
export interface GatewaySnapshot {
  gateway_id: string;
  hostname?: string;
  mode?: string;
  reported_at: string;
  received_at?: string;
  health?: GatewaySnapshotHealth;
  bgp?: GatewaySnapshotBGP;
  services?: GatewaySnapshotService[];
  tunnels?: GatewaySnapshotTunnel[];
  uplinks?: GatewaySnapshotUplink[];
  host_firewall?: GatewaySnapshotHostFirewall;
  firewall?: GatewaySnapshotFirewall;
  nat?: GatewaySnapshotNAT;
  pipeline?: GatewaySnapshotPipeline;
  overlay?: GatewaySnapshotOverlay;
  pxe?: { status?: string; listen_address?: string; boots_served?: number; started_at?: string };
  dhcp?: { status?: string; lease_count?: number };
  annotations?: Record<string, string>;
}

/** Overall and per-component health. */
export interface GatewaySnapshotHealth {
  status?: string;
  components?: Record<string, string>;
  message?: string;
}

/** The BGP section: identity plus one entry per session. */
export interface GatewaySnapshotBGP {
  local_asn?: number;
  router_id?: string;
  peer_count: number;
  established_peers: number;
  announced_prefixes?: string[];
  received_prefixes: number;
  peers?: GatewaySnapshotBGPPeer[];
}

/** One BGP session as the speaker reports it. */
export interface GatewaySnapshotBGPPeer {
  address: string;
  asn?: number;
  description?: string;
  /** RFC 4271 FSM state: Idle, Connect, Active, OpenSent, OpenConfirm, Established. */
  state: string;
  uptime_seconds?: number;
  admin_down?: boolean;
  prefixes_received: number;
  /** What import policy admitted; the gap to prefixes_received is what was rejected. */
  prefixes_accepted: number;
  prefixes_sent: number;
  messages_received?: number;
  messages_sent?: number;
  local_address?: string;
  remote_router_id?: string;
  hold_time_seconds?: number;
  families?: string[];
  last_error?: string;
  bfd?: GatewaySnapshotBFD;
}

/** One neighbour's single-hop BFD session (RFC 5881). */
export interface GatewaySnapshotBFD {
  /** up, down, admin-down, init or unknown. */
  state: string;
  remote_state?: string;
  failure_transitions?: number;
  last_failure?: string;
  diagnostic?: string;
  remote_diagnostic?: string;
  tx_interval_ms?: number;
  rx_interval_ms?: number;
  detection_multiplier?: number;
}

/** One configured service section's disposition. */
export interface GatewaySnapshotService {
  name: string;
  active: boolean;
  healthy: boolean;
  /** The blocker behind a section the gateway refuses to run. */
  refused_reason?: string;
}

/** One managed tunnel. */
export interface GatewaySnapshotTunnel {
  name: string;
  transport?: string;
  type?: string;
  /** up, down or unknown. */
  state: string;
  uplink?: string;
  bound?: boolean;
  local_ip?: string;
  remote_ip?: string;
  tunnel_ip?: string;
  rx_bytes?: number;
  tx_bytes?: number;
  rx_packets?: number;
  tx_packets?: number;
  rekey_seconds?: number;
  last_rekey?: string;
}

/** One WAN uplink's policy-routing state. */
export interface GatewaySnapshotUplink {
  name: string;
  interface?: string;
  table: number;
  gateway_v4?: string;
  gateway_v6?: string;
  addresses?: string[];
  priority?: number;
  rule_count: number;
  tunnels?: string[];
}

/** The nftables host packet filter. */
export interface GatewaySnapshotHostFirewall {
  active: boolean;
  installed: boolean;
  fingerprint?: string;
  rule_count: number;
  last_reconcile?: string;
  last_error?: string;
}

/** The OVS conntrack firewall. */
export interface GatewaySnapshotFirewall {
  active: boolean;
  flow_count: number;
  last_reconcile?: string;
  ct_zones?: Record<string, number>;
}

/** The OVS NAT service, per-uplink pools included. */
export interface GatewaySnapshotNAT {
  active: boolean;
  snat_enabled: boolean;
  dnat_rules: number;
  ct_zone?: number;
  uplinks?: GatewaySnapshotNATUplink[];
}

/** One uplink's translation resources. */
export interface GatewaySnapshotNATUplink {
  name: string;
  default?: boolean;
  pool_addresses: number;
  ports: number;
  static: number;
}

/** The base OVS pipeline the gateway holds on its bridge. */
export interface GatewaySnapshotPipeline {
  installed: boolean;
  bridge?: string;
  owner?: string;
  terminal?: string;
  fail_mode?: string;
}

/**
 * The overlay datapath and its admission state.
 *
 * The server writes a time the gateway did not report as Go's zero time, in
 * the year 0001. An optional counter or flag is absent when zero or false.
 */
export interface GatewaySnapshotOverlay {
  running: boolean;
  local_vtep?: string;
  vni_count?: number;
  remote_vtep_count?: number;
  local_mac_count?: number;
  remote_mac_count?: number;
  prefix_count?: number;
  /** Remote MAC/IP bindings the overlay refused or holds back. */
  refused_bindings?: number;
  /** Replays of a refused VTEP's routes that failed. */
  refused_replays?: number;
  l3_vni?: number;
  arp_suppression_enabled?: boolean;
  anycast_gateway_configured?: boolean;
  started_at?: string;
  /** Time since the start, in nanoseconds. */
  uptime?: number;
  /**
   * The admitted VTEPs. The ids are JSON numbers here, so one above 2^53
   * loses digits; `listAdmittedVTEPs` returns them exactly.
   */
  admitted_vteps?: Array<{
    vtep: string;
    device_id?: number;
    host_id?: string;
    serial?: string;
    hostname?: string;
    allocation_id?: string;
    baseline_source?: string;
    profile_id?: number;
    verdict_at?: string;
  }>;
  /** Neighbour-discovery packets of the overlay, by outcome. */
  nd_counters: {
    punted: number;
    answered: number;
    meter_dropped: number;
    queue_dropped: number;
    fell_through: number;
  };
}

/**
 * Response of the control plane's fleet read: every gateway that has
 * reported, newest report first.
 */
export interface ListGatewayStateResponse {
  gateways: GatewaySnapshot[];
}

// =============================================================================
// Admitted VTEPs (/api/v1/sdn/gateway/overlay/vteps)
// =============================================================================

/**
 * One VTEP a gateway reported as admitted to its overlay.
 *
 * The device and profile ids are 64-bit numbers, which a JavaScript number
 * does not hold exactly, so both are decimal strings.
 */
export interface GatewayAdmittedVTEP {
  /** Tunnel endpoint address, IPv4 or IPv6 */
  vtep: string;
  /** Device id, a decimal string; '0' when the gateway reported none */
  deviceId: string;
  /** Host id; empty when the gateway reported none */
  hostId: string;
  /** Serial number; empty when the gateway reported none */
  serial: string;
  /** Hostname; empty when the gateway reported none */
  hostname: string;
  /** Address allocation id; empty when the gateway reported none */
  allocationId: string;
  /** Source of the baseline the device was judged by; empty when not reported */
  baselineSource: string;
  /** Profile id, a decimal string; '0' when the gateway reported none */
  profileId: string;
  /** Time of the attestation verdict; left out when the gateway reported none */
  verdictAt?: string;
}

/**
 * NAT64 translator health (RFC 6146).
 *
 * Every field except the identity pair is what the kernel reported, not
 * what the configuration asked for: a started service whose instance has
 * gone reports `instance_present` false.
 */
export interface NAT64Status {
  /** Whether the service is started. */
  active: boolean;
  /** Whether the kernel held the instance at the last check. */
  instance_present: boolean;
  /** The RFC 6052 translation prefix in use. */
  prefix: string;
  /** The kernel instance name. */
  instance: string;
  /** Live translation session count. */
  sessions: number;
  /** Allocated address:port pairs. */
  pool4_used: number;
  /** The translator's reported version. */
  module_version?: string;
  /** Pipeline flows the service holds. */
  flow_count: number;
  /** When the translator and flows were last converged. */
  last_reconcile?: string;
  /** The last reconcile failure, absent when the last succeeded. */
  last_error?: string;
  /** When this snapshot was taken. */
  timestamp: string;
}

/** Response of the NAT64 status endpoint. */
export type GetNAT64StatusResponse = NAT64Status;
