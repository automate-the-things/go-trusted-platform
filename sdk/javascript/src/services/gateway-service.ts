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
  IPAMPoolWriteRequest,
  IPAMPoolRecord,
  IPAMPoolActionResponse,
  AllocateIPRequest,
  AllocateIPResponse,
  ReleaseIPRequest,
  ReleaseIPResponse,
  ListAllocationsRequest,
  ListAllocationsResponse,
  GatewaySnapshot,
  ListGatewayStateResponse,
  ListGatewaySnapshotsResponse,
  GetGatewaySnapshotResponse,
  ListGatewayAdmittedVTEPsResponse,
  GetGatewayAdmittedVTEPResponse,
  GetNAT64StatusResponse,
} from '../types/gateway.js';

/** The web service's IPAM pool route (pkg/webservice/v1/rest/gateway/ipam.go). */
const IPAM_POOLS_PATH = '/v1/sdn/gateway/ipam/pools';

// Admitted VTEPs are served at the same path on the web service and the
// daemon transport (pkg/webservice/v1/rest/gateway/snapshot.go), outside
// this service's /v1/gateway basePath.
const ADMITTED_VTEPS_PATH = '/v1/sdn/gateway/overlay/vteps';

// Proto map fields of the snapshot: their keys are data, never renamed.
const SNAPSHOT_MAP_FIELDS = new Set(['annotations', 'components', 'ct_zones']);

// The snapshot's 64-bit integer fields (snake_case), which protojson writes
// as decimal strings and the store's JSON as numbers.
const SNAPSHOT_INT64_FIELDS = new Set([
  'uptime_seconds',
  'refused_bindings',
  'refused_replays',
  'punted',
  'answered',
  'meter_dropped',
  'queue_dropped',
  'fell_through',
  'prefixes_received',
  'prefixes_accepted',
  'prefixes_sent',
  'messages_received',
  'messages_sent',
  'failure_transitions',
  'tx_interval_ms',
  'rx_interval_ms',
  'rx_bytes',
  'tx_bytes',
  'rx_packets',
  'tx_packets',
  'rekey_seconds',
  'device_id',
  'profile_id',
]);

function snakeCase(key: string): string {
  return key.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`);
}

function storeValue(key: string, value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => storeValue(key, item));
  }
  if (value !== null && typeof value === 'object') {
    if (SNAPSHOT_MAP_FIELDS.has(key)) {
      return { ...(value as Record<string, unknown>) };
    }
    return storeObject(value as Record<string, unknown>);
  }
  if (typeof value === 'string' && SNAPSHOT_INT64_FIELDS.has(key) && /^-?\d+$/.test(value)) {
    const n = Number(value);
    // A counter past 2^53 stays a string rather than losing precision.
    return Number.isSafeInteger(n) ? n : value;
  }
  return value;
}

function storeObject(message: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [wireKey, value] of Object.entries(message)) {
    // protojson writes an unset message as null; the store's JSON leaves a
    // section the gateway does not run out altogether.
    if (value === null || value === undefined) {
      continue;
    }
    const key = snakeCase(wireKey);
    out[key] = storeValue(key, value);
  }
  return out;
}

/**
 * Turns a protojson `GatewaySnapshot` (camelCase keys, null for an unset
 * section, 64-bit counters as strings) into the snake_case
 * {@link GatewaySnapshot} the control-plane store read answers.
 */
export function snapshotFromProtoJSON(message: unknown): GatewaySnapshot {
  if (message === null || typeof message !== 'object') {
    return message as GatewaySnapshot;
  }
  return storeObject(message as Record<string, unknown>) as unknown as GatewaySnapshot;
}

// The admitted VTEP routes read the gateway from the gateway_id query.
function gatewayQuery(gatewayId?: string): string {
  return gatewayId ? `?gateway_id=${encodeURIComponent(gatewayId)}` : '';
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
  // GatewayService snapshot RPCs on the web service (#2051)
  // =========================================================================

  /**
   * List every reported gateway's snapshot through the `ListGatewaySnapshots`
   * RPC (`GET /api/v1/gateway/snapshots`). Each snapshot comes back in the
   * snake_case {@link GatewaySnapshot} shape, as {@link listState} answers.
   *
   * @returns Every reported gateway's snapshot
   */
  async listSnapshots(): Promise<ApiResponse<ListGatewaySnapshotsResponse>> {
    const response = await this.client.get<ListGatewaySnapshotsResponse>(this.buildUrl('/snapshots'));
    if (!response.success || response.data === undefined) {
      return response;
    }
    const snapshots = Array.isArray(response.data.snapshots) ? response.data.snapshots : [];
    return { ...response, data: { snapshots: snapshots.map((s) => snapshotFromProtoJSON(s)) } };
  }

  /**
   * Get one gateway's snapshot through the `GetGatewaySnapshot` RPC
   * (`GET /api/v1/gateway/snapshots/{gateway_id}`), in the snake_case
   * {@link GatewaySnapshot} shape.
   *
   * @param gatewayId - The reporting gateway's id
   * @returns That gateway's snapshot
   */
  async getSnapshot(gatewayId: string): Promise<ApiResponse<GetGatewaySnapshotResponse>> {
    const response = await this.client.get<GetGatewaySnapshotResponse>(
      this.buildUrl(`/snapshots/${encodeURIComponent(gatewayId)}`)
    );
    if (!response.success || response.data?.snapshot === undefined || response.data.snapshot === null) {
      return response;
    }
    return { ...response, data: { snapshot: snapshotFromProtoJSON(response.data.snapshot) } };
  }

  /**
   * List the VTEPs the gateway's overlay admitted
   * (`GET /api/v1/sdn/gateway/overlay/vteps`).
   *
   * @param gatewayId - A reporting gateway's id; omitted reads this node's
   *   own overlay
   * @returns The admitted VTEPs
   */
  async listAdmittedVTEPs(gatewayId?: string): Promise<ApiResponse<ListGatewayAdmittedVTEPsResponse>> {
    return this.client.get<ListGatewayAdmittedVTEPsResponse>(
      `${ADMITTED_VTEPS_PATH}${gatewayQuery(gatewayId)}`
    );
  }

  /**
   * Get one admitted VTEP by its address
   * (`GET /api/v1/sdn/gateway/overlay/vteps/{vtep}`). An address that is not
   * an IP is answered 400 by the server.
   *
   * @param vtep - The VTEP address
   * @param gatewayId - A reporting gateway's id; omitted reads this node's
   *   own overlay
   * @returns The admitted VTEP
   */
  async getAdmittedVTEP(vtep: string, gatewayId?: string): Promise<ApiResponse<GetGatewayAdmittedVTEPResponse>> {
    return this.client.get<GetGatewayAdmittedVTEPResponse>(
      `${ADMITTED_VTEPS_PATH}/${encodeURIComponent(vtep)}${gatewayQuery(gatewayId)}`
    );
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

  // Pool create, get, update and delete are served only by the web
  // service's IPAMRouter (pkg/webservice/v1/rest/gateway/ipam.go) under
  // /api/v1/sdn/gateway/ipam/pools, so these paths are absolute rather than
  // built from basePath, and they speak that router's JSON
  // (IPAMPoolWriteRequest / IPAMPoolRecord), not the proto JSON of IPAMPool.

  /**
   * Create an IPAM pool
   *
   * @param request - The pool to create
   * @returns The created pool
   */
  async createIPAMPool(request: IPAMPoolWriteRequest): Promise<ApiResponse<IPAMPoolRecord>> {
    return this.client.post<IPAMPoolRecord>(IPAM_POOLS_PATH, request);
  }

  /**
   * Get one IPAM pool
   *
   * @param id - The pool id
   * @returns The pool
   */
  async getIPAMPool(id: string): Promise<ApiResponse<IPAMPoolRecord>> {
    return this.client.get<IPAMPoolRecord>(`${IPAM_POOLS_PATH}/${encodeURIComponent(id)}`);
  }

  /**
   * Update an IPAM pool
   *
   * @param id - The pool id
   * @param request - The fields to change; an omitted reserved or range
   *   field keeps the pool's value
   * @returns The updated pool
   */
  async updateIPAMPool(id: string, request: IPAMPoolWriteRequest): Promise<ApiResponse<IPAMPoolRecord>> {
    return this.client.put<IPAMPoolRecord>(`${IPAM_POOLS_PATH}/${encodeURIComponent(id)}`, request);
  }

  /**
   * Delete an IPAM pool
   *
   * @param id - The pool id
   * @returns The delete result
   */
  async deleteIPAMPool(id: string): Promise<ApiResponse<IPAMPoolActionResponse>> {
    return this.client.delete<IPAMPoolActionResponse>(`${IPAM_POOLS_PATH}/${encodeURIComponent(id)}`);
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
}
