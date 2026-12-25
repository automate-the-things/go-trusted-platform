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
  GetNAT64StatusResponse,
  IPAMPoolRecord,
  IPAMPoolCreateRequest,
  IPAMPoolUpdateRequest,
  IPAMPoolActionResponse,
} from '../types/gateway.js';

/** Base path of the IPAM pool CRUD surface (rest/gateway/ipam.go). */
const SDN_GATEWAY_BASE = '/v1/sdn/gateway';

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
   * basePath: the gateway feature is served by two REST routers — the web
   * service at `/api/v1/gateway/...` (status, mode, BGP, IPAM, state) and the
   * daemon transport at `/api/v1/sdn/gateway/...` — and NAT64 is registered
   * only on the daemon one (`pkg/api/rest/gateway_nat64_handlers.go`, and
   * docs/gateway/api.md §5a). Building it from basePath would request a path
   * nothing routes and return a 404 indistinguishable from a gateway with no
   * translator configured.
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
   * server keeps an omitted field, while an empty `reserved` list or an
   * empty `rangeStart`/`rangeEnd` clears it.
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
}
