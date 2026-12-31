/**
 * Gateway Service
 *
 * Provides operations for multi-mode gateway management including BGP and IPAM.
 */

import type { ApiClient } from '../client/api-client.js';
import type { Transport } from '../transport/transport.js';
import type { ApiResponse } from '../types/api.js';
import { BaseService } from './base-service.js';
import type {
  GetGatewayStatusResponse,
  SetGatewayModeRequest,
  SetGatewayModeResponse,
  GetBGPStatusResponse,
  ListBGPPeersResponse,
  AnnouncePrefixRequest,
  AnnouncePrefixResponse,
  WithdrawPrefixRequest,
  WithdrawPrefixResponse,
  ListAnnouncedPrefixesResponse,
  ListIPAMPoolsResponse,
  AllocateIPRequest,
  AllocateIPResponse,
  ReleaseIPRequest,
  ReleaseIPResponse,
  ListAllocationsRequest,
  ListAllocationsResponse,
  GatewaySnapshot,
  ListGatewayStateResponse,
  GatewayAdmittedVTEP,
  GetNAT64StatusResponse,
  IPAMPoolRecord,
  IPAMPoolCreateRequest,
  IPAMPoolUpdateRequest,
  IPAMPoolActionResponse,
  LBBackend,
  LBBackendStatus,
  AddVIPRequest,
  LBVIP,
  ListVIPsResponse,
  LBStatus,
  PerfFlowsRequest,
  PerfFlowsResult,
  PerfDatapath,
  PerfConntrack,
} from '../types/gateway.js';

/**
 * Base path of the IPAM pool, load balancer, flow measurement and datapath
 * counter surfaces (rest/gateway/ipam.go, lb.go and perf.go).
 */
const SDN_GATEWAY_BASE = '/v1/sdn/gateway';

/**
 * How long getPerfFlows waits for its answer: the time the server gives a run
 * and its clean-up (perfFlowsReplyWindow in rest/gateway/perf.go).
 */
const PERF_FLOWS_TIMEOUT_MS = 120_000;

/** A pool on the snake_case wire of rest/gateway/ipam.go. */
interface WireIPAMPool {
  id: string;
  name: string;
  cidr: string;
  gateway?: string;
  zone?: string;
  description?: string;
  total: number;
  allocated: number;
  available: number;
  default_lease_duration_nanos?: number;
  inactivity_timeout_nanos?: number;
  reserved?: string[];
  range_start?: string;
  range_end?: string;
  created_at?: string;
  updated_at?: string;
}

/** The pool-delete answer on the wire. */
interface WireIPAMAction {
  resource_id: string;
  resource_type: string;
  action: string;
  success: boolean;
  message?: string;
}

/**
 * Builds the snake_case pool body from the fields the caller set. An omitted
 * field is left out, so an update keeps the pool's value; an empty
 * `reserved` list or an empty range bound is sent, and clears it.
 */
function toWireIPAMPoolUpdate(
  request: IPAMPoolCreateRequest | IPAMPoolUpdateRequest
): Record<string, unknown> {
  const body: Record<string, unknown> = {};
  if (request.name !== undefined) {
    body.name = request.name;
  }
  if (request.gateway !== undefined) {
    body.gateway = request.gateway;
  }
  if (request.zone !== undefined) {
    body.zone = request.zone;
  }
  if (request.description !== undefined) {
    body.description = request.description;
  }
  if (request.defaultLeaseDurationNanos !== undefined) {
    body.default_lease_duration_nanos = request.defaultLeaseDurationNanos;
  }
  if (request.inactivityTimeoutNanos !== undefined) {
    body.inactivity_timeout_nanos = request.inactivityTimeoutNanos;
  }
  if (request.reserved !== undefined) {
    body.reserved = [...request.reserved];
  }
  if (request.rangeStart !== undefined) {
    body.range_start = request.rangeStart;
  }
  if (request.rangeEnd !== undefined) {
    body.range_end = request.rangeEnd;
  }
  return body;
}

/** Builds the pool-create body: the update fields plus the two fixed at creation. */
function toWireIPAMPoolCreate(request: IPAMPoolCreateRequest): Record<string, unknown> {
  const body = toWireIPAMPoolUpdate(request);
  body.cidr = request.cidr;
  if (request.id !== undefined) {
    body.id = request.id;
  }
  return body;
}

/** Maps a wire pool to the SDK record. */
function fromWireIPAMPool(wire: WireIPAMPool): IPAMPoolRecord {
  const pool: IPAMPoolRecord = {
    id: wire.id,
    name: wire.name,
    cidr: wire.cidr,
    total: wire.total,
    allocated: wire.allocated,
    available: wire.available,
  };
  if (wire.gateway !== undefined) {
    pool.gateway = wire.gateway;
  }
  if (wire.zone !== undefined) {
    pool.zone = wire.zone;
  }
  if (wire.description !== undefined) {
    pool.description = wire.description;
  }
  if (wire.default_lease_duration_nanos !== undefined) {
    pool.defaultLeaseDurationNanos = wire.default_lease_duration_nanos;
  }
  if (wire.inactivity_timeout_nanos !== undefined) {
    pool.inactivityTimeoutNanos = wire.inactivity_timeout_nanos;
  }
  if (wire.reserved !== undefined) {
    pool.reserved = wire.reserved;
  }
  if (wire.range_start !== undefined) {
    pool.rangeStart = wire.range_start;
  }
  if (wire.range_end !== undefined) {
    pool.rangeEnd = wire.range_end;
  }
  if (wire.created_at !== undefined) {
    pool.createdAt = wire.created_at;
  }
  if (wire.updated_at !== undefined) {
    pool.updatedAt = wire.updated_at;
  }
  return pool;
}

/**
 * Maps the data of a pool answer. An answer with no data (a refusal) is
 * returned as it is, the same object, so the caller sees what the server sent.
 */
function mapPoolResponse(response: ApiResponse<WireIPAMPool>): ApiResponse<IPAMPoolRecord> {
  const { data } = response;
  if (data === undefined) {
    const unmapped: Omit<ApiResponse<WireIPAMPool>, 'data'> = response;
    return unmapped;
  }
  return { ...response, data: fromWireIPAMPool(data) };
}

/** Maps the data of the pool-delete answer, leaving an error answer unchanged. */
function mapActionResponse(response: ApiResponse<WireIPAMAction>): ApiResponse<IPAMPoolActionResponse> {
  const { data } = response;
  if (data === undefined) {
    const unmapped: Omit<ApiResponse<WireIPAMAction>, 'data'> = response;
    return unmapped;
  }
  const action: IPAMPoolActionResponse = {
    resourceId: data.resource_id,
    resourceType: data.resource_type,
    action: data.action,
    success: data.success,
  };
  if (data.message !== undefined) {
    action.message = data.message;
  }
  return { ...response, data: action };
}

/**
 * A VIP on the snake_case wire of rest/gateway/lb.go. A backend and its
 * status have the same field names on the wire and in the SDK.
 */
interface WireLBVIP {
  address: string;
  port: number;
  protocol: string;
  algorithm: string;
  ct_zone: number;
  group_id: number;
  backends: LBBackendStatus[];
}

/** The VIP list on the wire. */
interface WireLBVIPList {
  vips: WireLBVIP[];
  count: number;
  timestamp: string;
}

/** The load balancer status on the wire. */
interface WireLBStatus {
  active: boolean;
  vip_count: number;
  healthy_backends: number;
  total_backends: number;
  last_reconcile?: string;
  timestamp: string;
}

/** The result of a flow measurement on the wire of rest/gateway/perf.go. */
interface WirePerfFlows {
  installed: number;
  duration_ns: number;
  flows_per_second: number;
  batched: boolean;
  bridge: string;
}

/** The datapath counters on the wire of rest/gateway/perf.go. */
interface WirePerfDatapath {
  hits: number;
  misses: number;
  lost: number;
  offloaded_flow_count: number;
  hw_offload_enabled: boolean;
  datapath_type: string;
  bridge: string;
}

/** The conntrack summary on the wire. */
interface WirePerfConntrack {
  total_entries: number;
  per_zone: Record<string, number>;
}

/** Copies the known fields of a backend, leaving an unset weight out. */
function copyLBBackend(backend: LBBackend): LBBackend {
  const copy: LBBackend = { address: backend.address, port: backend.port };
  if (backend.weight !== undefined) {
    copy.weight = backend.weight;
  }
  return copy;
}

/** Builds the VIP body, leaving an unset algorithm out. */
function toWireVIP(request: AddVIPRequest): Record<string, unknown> {
  const body: Record<string, unknown> = {
    address: request.address,
    port: request.port,
    protocol: request.protocol,
  };
  if (request.algorithm !== undefined) {
    body.algorithm = request.algorithm;
  }
  body.backends = request.backends.map(copyLBBackend);
  return body;
}

/** Maps a wire VIP to the SDK type. */
function fromWireVIP(wire: WireLBVIP): LBVIP {
  return {
    address: wire.address,
    port: wire.port,
    protocol: wire.protocol,
    algorithm: wire.algorithm,
    ctZone: wire.ct_zone,
    groupId: wire.group_id,
    backends: wire.backends.map((status) => ({
      backend: copyLBBackend(status.backend),
      healthy: status.healthy,
    })),
  };
}

/** Maps the wire VIP list to the SDK type. */
function fromWireVIPList(wire: WireLBVIPList): ListVIPsResponse {
  return { vips: wire.vips.map(fromWireVIP), count: wire.count, timestamp: wire.timestamp };
}

/**
 * Maps the wire status to the SDK type. Before the first reconcile the
 * server sends Go's zero time, in the year 0001; `lastReconcile` is left out
 * then.
 */
function fromWireLBStatus(wire: WireLBStatus): LBStatus {
  const status: LBStatus = {
    active: wire.active,
    vipCount: wire.vip_count,
    healthyBackends: wire.healthy_backends,
    totalBackends: wire.total_backends,
    timestamp: wire.timestamp,
  };
  if (wire.last_reconcile !== undefined && !wire.last_reconcile.startsWith('0001-')) {
    status.lastReconcile = wire.last_reconcile;
  }
  return status;
}

/**
 * Builds the measurement body from the fields the caller set. It is always an
 * object, because the server refuses a request without a body.
 */
function toWirePerfFlows(request: PerfFlowsRequest): Record<string, unknown> {
  const body: Record<string, unknown> = {};
  if (request.count !== undefined) {
    body.count = request.count;
  }
  if (request.batch !== undefined) {
    body.batch = request.batch;
  }
  if (request.bridge !== undefined) {
    body.bridge = request.bridge;
  }
  return body;
}

/** Maps the wire result of a flow measurement to the SDK type. */
function fromWirePerfFlows(wire: WirePerfFlows): PerfFlowsResult {
  return {
    installed: wire.installed,
    durationNs: wire.duration_ns,
    flowsPerSecond: wire.flows_per_second,
    batched: wire.batched,
    bridge: wire.bridge,
  };
}

/** Maps the wire datapath counters to the SDK type. */
function fromWirePerfDatapath(wire: WirePerfDatapath): PerfDatapath {
  return {
    hits: wire.hits,
    misses: wire.misses,
    lost: wire.lost,
    offloadedFlowCount: wire.offloaded_flow_count,
    hwOffloadEnabled: wire.hw_offload_enabled,
    datapathType: wire.datapath_type,
    bridge: wire.bridge,
  };
}

/** Maps the wire conntrack summary to the SDK type. */
function fromWirePerfConntrack(wire: WirePerfConntrack): PerfConntrack {
  return { totalEntries: wire.total_entries, perZone: wire.per_zone };
}

/**
 * An admitted VTEP in the protobuf JSON of rest/gateway/vteps.go. A 64-bit id
 * is a decimal string. Protobuf JSON may leave out a field without a value,
 * and writes an unset time as null.
 */
interface WireAdmittedVTEP {
  vtep?: string;
  deviceId?: string;
  hostId?: string;
  serial?: string;
  hostname?: string;
  allocationId?: string;
  baselineSource?: string;
  profileId?: string;
  verdictAt?: string | null;
}

/** Maps a wire VTEP to the SDK type; a field left out has its zero value. */
function fromWireAdmittedVTEP(wire: WireAdmittedVTEP): GatewayAdmittedVTEP {
  const vtep: GatewayAdmittedVTEP = {
    vtep: wire.vtep ?? '',
    deviceId: wire.deviceId ?? '0',
    hostId: wire.hostId ?? '',
    serial: wire.serial ?? '',
    hostname: wire.hostname ?? '',
    allocationId: wire.allocationId ?? '',
    baselineSource: wire.baselineSource ?? '',
    profileId: wire.profileId ?? '0',
  };
  if (wire.verdictAt !== undefined && wire.verdictAt !== null) {
    vtep.verdictAt = wire.verdictAt;
  }
  return vtep;
}

/**
 * Maps the data of an answer with `map`. An answer with no data (a refusal)
 * is returned as it is, the same object, so the caller sees what the server
 * sent.
 */
function mapDataResponse<W extends object, R>(
  response: ApiResponse<W>,
  map: (wire: W) => R
): ApiResponse<R> {
  const { data } = response;
  if (data === undefined) {
    const unmapped: Omit<ApiResponse<W>, 'data'> = response;
    return unmapped;
  }
  return { ...response, data: map(data) };
}

/**
 * Gateway Service class
 *
 * @example
 * ```typescript
 * const client = new PlatformClient({ baseUrl: 'https://api.example.com' });
 *
 * // Get gateway status
 * const status = await client.gateway.getStatus();
 *
 * // Announce a prefix via BGP
 * await client.gateway.announcePrefix({
 *   prefix: '198.51.100.0/24',
 *   nextHop: '192.0.2.1',
 * });
 *
 * // Allocate IP from pool
 * const ip = await client.gateway.allocateIP({
 *   poolId: 'default-pool',
 *   hostname: 'server-001',
 * });
 * ```
 */
export class GatewayService extends BaseService {
  /**
   * Creates a new Gateway service instance
   *
   * @param client - The API client to use for requests
   */
  constructor(client: Transport | ApiClient) {
    super(client, '/v1/gateway');
  }

  // =========================================================================
  // Gateway Status Operations
  // =========================================================================

  /**
   * Get gateway status
   *
   * @returns Gateway status
   */
  async getStatus(): Promise<ApiResponse<GetGatewayStatusResponse>> {
    return this.client.get<GetGatewayStatusResponse>(this.buildUrl('/status'));
  }

  /**
   * Set gateway mode
   *
   * @param request - Mode request
   * @returns Updated status
   */
  async setMode(request: SetGatewayModeRequest): Promise<ApiResponse<SetGatewayModeResponse>> {
    return this.client.post<SetGatewayModeResponse>(this.buildUrl('/mode'), request);
  }

  // =========================================================================
  // Telemetry snapshots (#594)
  // =========================================================================

  /**
   * List the telemetry snapshot of every gateway that has reported to this
   * control plane, newest report first.
   *
   * This is the control plane's fleet read: it returns what each gatewayd
   * reported, whether or not this node runs a gateway itself.
   *
   * @returns Every reported gateway's snapshot
   */
  async listState(): Promise<ApiResponse<ListGatewayStateResponse>> {
    return this.client.get<ListGatewayStateResponse>(this.buildUrl('/state'));
  }

  /**
   * Get one gateway's telemetry snapshot: BGP sessions with their BFD state
   * and prefix counters, tunnels, uplink policy routes, the host filter, NAT,
   * the base OVS pipeline and every service's active/healthy state.
   *
   * A section the gateway does not run is absent from the snapshot rather
   * than present and empty.
   *
   * @param gatewayId - The reporting gateway's id
   * @returns That gateway's snapshot
   */
  async getState(gatewayId: string): Promise<ApiResponse<GatewaySnapshot>> {
    return this.client.get<GatewaySnapshot>(this.buildUrl(`/state/${encodeURIComponent(gatewayId)}`));
  }

  /**
   * Forget a gateway's cached state. Used when a gateway is decommissioned;
   * a live gateway re-reports on its next telemetry tick.
   *
   * @param gatewayId - The reporting gateway's id
   */
  async deleteState(gatewayId: string): Promise<ApiResponse<void>> {
    return this.client.delete(this.buildUrl(`/state/${encodeURIComponent(gatewayId)}`));
  }

  // =========================================================================
  // Admitted VTEPs (/v1/sdn/gateway/overlay/vteps)
  // =========================================================================

  /**
   * List the VTEPs a gateway reported as admitted to its overlay.
   *
   * A gateway that reports no overlay section answers 503, not an empty list.
   *
   * @param gatewayId - The reporting gateway's id; an empty id reads the
   *   gateway of the server's own node
   * @returns The admitted VTEPs
   */
  async listAdmittedVTEPs(gatewayId: string): Promise<ApiResponse<GatewayAdmittedVTEP[]>> {
    const response = await this.client.get<{ vteps?: WireAdmittedVTEP[] }>(
      this.buildUrlUnder(SDN_GATEWAY_BASE, `/overlay/vteps?gateway_id=${encodeURIComponent(gatewayId)}`)
    );
    return mapDataResponse(response, (wire) => (wire.vteps ?? []).map(fromWireAdmittedVTEP));
  }

  /**
   * Get one VTEP a gateway reported as admitted to its overlay.
   *
   * @param vtep - Tunnel endpoint address, IPv4 or IPv6
   * @param gatewayId - The reporting gateway's id; an empty id reads the
   *   gateway of the server's own node
   * @returns The admitted VTEP
   */
  async getAdmittedVTEP(vtep: string, gatewayId: string): Promise<ApiResponse<GatewayAdmittedVTEP>> {
    const response = await this.client.get<{ vtep: WireAdmittedVTEP }>(
      this.buildUrlUnder(
        SDN_GATEWAY_BASE,
        `/overlay/vteps/${this.encodePathSegment(vtep)}?gateway_id=${encodeURIComponent(gatewayId)}`
      )
    );
    return mapDataResponse(response, (wire) => fromWireAdmittedVTEP(wire.vtep));
  }

  // =========================================================================
  // NAT64 Operations
  // =========================================================================

  /**
   * Get the NAT64 translator health.
   *
   * The gateway owns a Jool kernel instance and hands it the frames
   * addressed to the RFC 6052 translation prefix. What comes back is what
   * the kernel said: a started service whose instance has gone reports
   * `instance_present` false.
   *
   * The path is absolute rather than built from this service's `/v1/gateway`
   * basePath: the web service (`pkg/webservice/v1/rest/gateway/nat64.go`) and
   * the daemon transport (`pkg/api/rest/gateway_nat64_handlers.go`, and
   * docs/gateway/api.md §5a) both serve NAT64 under `/api/v1/sdn/gateway/...`.
   * Building it from basePath would request a path nothing routes and return
   * a 404 indistinguishable from a gateway with no translator configured.
   *
   * @returns NAT64 translator status
   */
  async getNAT64Status(): Promise<ApiResponse<GetNAT64StatusResponse>> {
    return this.client.get<GetNAT64StatusResponse>('/v1/sdn/gateway/nat64/status');
  }

  // =========================================================================
  // BGP Operations
  // =========================================================================

  /**
   * Get BGP status
   *
   * @returns BGP status
   */
  async getBGPStatus(): Promise<ApiResponse<GetBGPStatusResponse>> {
    return this.client.get<GetBGPStatusResponse>(this.buildUrl('/bgp/status'));
  }

  /**
   * List BGP peers
   *
   * @returns List of peers
   */
  async listBGPPeers(): Promise<ApiResponse<ListBGPPeersResponse>> {
    return this.client.get<ListBGPPeersResponse>(this.buildUrl('/bgp/peers'));
  }

  /**
   * Announce a prefix via BGP
   *
   * @param request - Announcement request
   * @returns Announcement result
   */
  async announcePrefix(request: AnnouncePrefixRequest): Promise<ApiResponse<AnnouncePrefixResponse>> {
    return this.client.post<AnnouncePrefixResponse>(this.buildUrl('/bgp/prefixes'), request);
  }

  /**
   * Withdraw a prefix from BGP
   *
   * @param request - Withdrawal request
   * @returns Withdrawal result
   */
  async withdrawPrefix(request: WithdrawPrefixRequest): Promise<ApiResponse<WithdrawPrefixResponse>> {
    // DELETE /gateway/bgp/prefixes reads the CIDR from the `prefix` query
    // parameter (pkg/webservice/v1/rest/gateway/router.go withdrawPrefix).
    return this.client.delete<WithdrawPrefixResponse>(
      this.buildUrl(`/bgp/prefixes?prefix=${encodeURIComponent(request.prefix)}`)
    );
  }

  /**
   * List announced prefixes
   *
   * @returns List of announced prefixes
   */
  async listAnnouncedPrefixes(): Promise<ApiResponse<ListAnnouncedPrefixesResponse>> {
    return this.client.get<ListAnnouncedPrefixesResponse>(this.buildUrl('/bgp/prefixes'));
  }

  // =========================================================================
  // IPAM Operations
  // =========================================================================

  /**
   * List IPAM pools
   *
   * @returns List of pools
   */
  async listIPAMPools(): Promise<ApiResponse<ListIPAMPoolsResponse>> {
    return this.client.get<ListIPAMPoolsResponse>(this.buildUrl('/ipam/pools'));
  }

  /**
   * Allocate an IP from a pool
   *
   * @param request - Allocation request
   * @returns Allocated IP
   */
  async allocateIP(request: AllocateIPRequest): Promise<ApiResponse<AllocateIPResponse>> {
    // POST /gateway/ipam/allocations decodes an AllocateIPRequest, pool id
    // included, from the body (router.go allocateIP).
    const body: AllocateIPRequest = { poolId: request.poolId };
    if (request.deviceId !== undefined) {
      body.deviceId = request.deviceId;
    }
    if (request.hostname !== undefined) {
      body.hostname = request.hostname;
    }
    return this.client.post<AllocateIPResponse>(this.buildUrl('/ipam/allocations'), body);
  }

  /**
   * Release an allocated IP
   *
   * @param request - Release request
   * @returns Release result
   */
  async releaseIP(request: ReleaseIPRequest): Promise<ApiResponse<ReleaseIPResponse>> {
    // DELETE /gateway/ipam/allocations reads the address from the `ip` query
    // parameter (router.go releaseIP).
    return this.client.delete<ReleaseIPResponse>(
      this.buildUrl(`/ipam/allocations?ip=${encodeURIComponent(request.ip)}`)
    );
  }

  /**
   * List IP allocations
   *
   * @param request - List request
   * @returns List of allocations
   */
  async listAllocations(request?: ListAllocationsRequest): Promise<ApiResponse<ListAllocationsResponse>> {
    // An empty poolId means every pool (ListAllocationsRequest), not a
    // filter. The router serves only GET /gateway/ipam/allocations, so the
    // pool goes in the `poolId` query parameter, never a /pools/{id} path.
    if (request?.poolId !== undefined && request.poolId !== '') {
      return this.client.get<ListAllocationsResponse>(
        this.buildUrl(`/ipam/allocations?poolId=${encodeURIComponent(request.poolId)}`)
      );
    }
    return this.client.get<ListAllocationsResponse>(this.buildUrl('/ipam/allocations'));
  }

  // =========================================================================
  // IPAM Pool CRUD (/v1/sdn/gateway/ipam/pools)
  // =========================================================================

  /**
   * Create an IPAM pool (the server answers 201).
   *
   * @param request - The pool; name and cidr are required
   * @returns The created pool
   */
  async createIPAMPool(request: IPAMPoolCreateRequest): Promise<ApiResponse<IPAMPoolRecord>> {
    const response = await this.client.post<WireIPAMPool>(
      this.buildUrlUnder(SDN_GATEWAY_BASE, '/ipam/pools'),
      toWireIPAMPoolCreate(request)
    );
    return mapPoolResponse(response);
  }

  /**
   * Get an IPAM pool
   *
   * @param id - Pool ID
   * @returns The pool
   */
  async getIPAMPool(id: string): Promise<ApiResponse<IPAMPoolRecord>> {
    const response = await this.client.get<WireIPAMPool>(
      this.buildUrlUnder(SDN_GATEWAY_BASE, `/ipam/pools/${this.encodePathSegment(id)}`)
    );
    return mapPoolResponse(response);
  }

  /**
   * Update an IPAM pool. Only the fields set in the request are sent: the
   * server keeps an omitted field, and an empty `reserved` list clears it.
   * To clear the range, send both `rangeStart` and `rangeEnd` as empty
   * strings: the server refuses one without the other.
   *
   * @param id - Pool ID
   * @param request - The fields to change
   * @returns The updated pool
   */
  async updateIPAMPool(id: string, request: IPAMPoolUpdateRequest): Promise<ApiResponse<IPAMPoolRecord>> {
    const response = await this.client.put<WireIPAMPool>(
      this.buildUrlUnder(SDN_GATEWAY_BASE, `/ipam/pools/${this.encodePathSegment(id)}`),
      toWireIPAMPoolUpdate(request)
    );
    return mapPoolResponse(response);
  }

  /**
   * Delete an IPAM pool
   *
   * @param id - Pool ID
   * @returns The delete action result
   */
  async deleteIPAMPool(id: string): Promise<ApiResponse<IPAMPoolActionResponse>> {
    const response = await this.client.delete<WireIPAMAction>(
      this.buildUrlUnder(SDN_GATEWAY_BASE, `/ipam/pools/${this.encodePathSegment(id)}`)
    );
    return mapActionResponse(response);
  }

  // =========================================================================
  // Load Balancer (/v1/sdn/gateway/lb)
  // =========================================================================

  /**
   * Add a load balancer VIP (the server answers 201).
   *
   * @param request - The VIP and its backends
   * @returns The created VIP
   */
  async addVIP(request: AddVIPRequest): Promise<ApiResponse<LBVIP>> {
    const response = await this.client.post<WireLBVIP>(
      this.buildUrlUnder(SDN_GATEWAY_BASE, '/lb/vips'),
      toWireVIP(request)
    );
    return mapDataResponse(response, fromWireVIP);
  }

  /**
   * List the load balancer VIPs
   *
   * @returns Every VIP with the health of its backends
   */
  async listVIPs(): Promise<ApiResponse<ListVIPsResponse>> {
    const response = await this.client.get<WireLBVIPList>(this.buildUrlUnder(SDN_GATEWAY_BASE, '/lb/vips'));
    return mapDataResponse(response, fromWireVIPList);
  }

  /**
   * Get a load balancer VIP
   *
   * @param protocol - Transport protocol of the VIP
   * @param address - Virtual address, IPv4 or IPv6
   * @param port - Virtual port
   * @returns The VIP
   */
  async getVIP(protocol: string, address: string, port: number): Promise<ApiResponse<LBVIP>> {
    const response = await this.client.get<WireLBVIP>(this.vipUrl(protocol, address, port));
    return mapDataResponse(response, fromWireVIP);
  }

  /**
   * Remove a load balancer VIP
   *
   * @param protocol - Transport protocol of the VIP
   * @param address - Virtual address, IPv4 or IPv6
   * @param port - Virtual port
   * @returns The remove action result
   */
  async removeVIP(protocol: string, address: string, port: number): Promise<ApiResponse<IPAMPoolActionResponse>> {
    const response = await this.client.delete<WireIPAMAction>(this.vipUrl(protocol, address, port));
    return mapActionResponse(response);
  }

  /**
   * Replace the backends of a load balancer VIP
   *
   * @param protocol - Transport protocol of the VIP
   * @param address - Virtual address, IPv4 or IPv6
   * @param port - Virtual port
   * @param backends - The new backends; they replace all the current ones
   * @returns The updated VIP
   */
  async setVIPBackends(
    protocol: string,
    address: string,
    port: number,
    backends: LBBackend[]
  ): Promise<ApiResponse<LBVIP>> {
    const response = await this.client.put<WireLBVIP>(`${this.vipUrl(protocol, address, port)}/backends`, {
      backends: backends.map(copyLBBackend),
    });
    return mapDataResponse(response, fromWireVIP);
  }

  /**
   * Get the health of the load balancer service
   *
   * @returns The load balancer status
   */
  async getLBStatus(): Promise<ApiResponse<LBStatus>> {
    const response = await this.client.get<WireLBStatus>(this.buildUrlUnder(SDN_GATEWAY_BASE, '/lb/status'));
    return mapDataResponse(response, fromWireLBStatus);
  }

  /** Builds the path of one VIP. */
  private vipUrl(protocol: string, address: string, port: number): string {
    const segments = [protocol, address, String(port)].map((segment) => this.encodePathSegment(segment));
    return this.buildUrlUnder(SDN_GATEWAY_BASE, `/lb/vips/${segments.join('/')}`);
  }

  // =========================================================================
  // Flow Measurement and Datapath Counters (/v1/sdn/gateway/perf)
  // =========================================================================

  /**
   * Measure how fast the server programs flows.
   *
   * The run installs flows on a live bridge and then removes them. The request
   * is sent once and never retried: when the answer is lost, a replay would
   * start a second run. It waits up to two minutes for the answer, whatever
   * the client's own request timeout is.
   *
   * @param request - Flow count, batching and bridge; the server's defaults
   *   for what is omitted
   * @returns The measured result
   */
  async getPerfFlows(request: PerfFlowsRequest = {}): Promise<ApiResponse<PerfFlowsResult>> {
    const response = await this.client.post<WirePerfFlows>(
      this.buildUrlUnder(SDN_GATEWAY_BASE, '/perf/flows'),
      toWirePerfFlows(request),
      { retry: { enabled: false }, timeout: PERF_FLOWS_TIMEOUT_MS }
    );
    return mapDataResponse(response, fromWirePerfFlows);
  }

  /**
   * Get the flow-table counters of the datapath
   *
   * @param bridge - Bridge to read; the server chooses its own when omitted
   * @returns The datapath counters
   */
  async getPerfDatapath(bridge?: string): Promise<ApiResponse<PerfDatapath>> {
    const query = bridge !== undefined && bridge !== '' ? `?bridge=${encodeURIComponent(bridge)}` : '';
    const response = await this.client.get<WirePerfDatapath>(
      this.buildUrlUnder(SDN_GATEWAY_BASE, `/perf/datapath${query}`)
    );
    return mapDataResponse(response, fromWirePerfDatapath);
  }

  /**
   * Get a summary of the connection tracking table
   *
   * @param zone - Conntrack zone to count, 0-65535; every zone when omitted.
   *   Zone 0 is a real zone, not "every zone".
   * @returns The conntrack summary
   */
  async getPerfConntrack(zone?: number): Promise<ApiResponse<PerfConntrack>> {
    const query = zone !== undefined ? `?zone=${encodeURIComponent(zone)}` : '';
    const response = await this.client.get<WirePerfConntrack>(
      this.buildUrlUnder(SDN_GATEWAY_BASE, `/perf/conntrack${query}`)
    );
    return mapDataResponse(response, fromWirePerfConntrack);
  }
}
