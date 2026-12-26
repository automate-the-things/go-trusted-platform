/**
 * Tenant Service
 *
 * Provides operations for multi-tenant platform management: lifecycle, quotas, keys and barriers.
 */

import type { ApiClient } from '../client/api-client.js';
import type { Transport } from '../transport/transport.js';
import type { ApiResponse } from '../types/api.js';
import { BaseService } from './base-service.js';
import { decodeInt64Fields } from './wire-int.js';
import type {
  ListTenantsRequest,
  ListTenantsResponse,
  GetTenantResponse,
  GetTenantByNameResponse,
  CreateTenantRequest,
  CreateTenantResponse,
  CreateInitialAdminInvitationRequest,
  CreateInitialAdminInvitationResponse,
  UpdateTenantRequest,
  UpdateTenantResponse,
  DeleteTenantResponse,
  SuspendTenantResponse,
  ResumeTenantResponse,
  GetQuotasResponse,
  UpdateQuotasRequest,
  UpdateQuotasResponse,
  GetUsageResponse,
  CheckQuotaRequest,
  CheckQuotaResponse,
  SyncTenantsResponse,
  RotateTenantDEKRequest,
  RotateTenantDEKResponse,
  GetTenantDEKStatusResponse,
  Tenant,
  TenantIsolationClass,
  InitTenantBarrierRequest,
  InitTenantBarrierResponse,
  UnsealTenantBarrierRequest,
  UnsealTenantBarrierResponse,
  SealTenantBarrierResponse,
} from '../types/tenant.js';

/**
 * The served routes write the proto TenantIsolationClass enum by its protojson
 * name; this maps each name to the word the SDK type declares.
 */
const SERVED_ISOLATION_CLASS = new Map<string, TenantIsolationClass>([
  ['TENANT_ISOLATION_CLASS_SHARED_NETWORK', 'shared-network'],
  ['TENANT_ISOLATION_CLASS_DEDICATED_CLUSTER', 'dedicated-cluster'],
]);

/**
 * Returns a copy of a served tenant whose isolation class is the SDK's word.
 * The unspecified class, and a name the SDK does not know, is left out.
 */
function toTenant(served: Tenant): Tenant {
  const { isolationClass: name, ...tenant } = served;
  const isolationClass = name === undefined ? undefined : SERVED_ISOLATION_CLASS.get(name);
  return isolationClass === undefined ? tenant : { ...tenant, isolationClass };
}

/**
 * Applies toTenant to the tenant of a successful reply; any other reply is
 * returned as it is.
 */
function withTenant<T extends { tenant?: Tenant }>(response: ApiResponse<T>): ApiResponse<T> {
  const tenant = response.success ? response.data?.tenant : undefined;
  if (!tenant) {
    return response;
  }
  return { ...response, data: { ...response.data, tenant: toTenant(tenant) } as T };
}

/**
 * Tenant Service class
 *
 * @example
 * ```typescript
 * const client = new PlatformClient({ baseUrl: 'https://api.example.com' });
 *
 * // Create a tenant
 * const tenant = await client.tenant.createTenant({
 *   name: 'acme-corp',
 *   displayName: 'ACME Corporation',
 *   computeQuota: { maxVms: 50, maxContainers: 100 },
 * });
 *
 * // Check quota availability
 * const available = await client.tenant.checkQuota({
 *   tenantId: tenant.data.tenant.id,
 *   resource: 'vms',
 *   amount: 5,
 * });
 * ```
 */
export class TenantService extends BaseService {
  /**
   * Creates a new Tenant service instance
   *
   * @param client - The API client to use for requests
   */
  constructor(client: Transport | ApiClient) {
    super(client, '/v1/tenants');
  }

  // =========================================================================
  // Tenant CRUD Operations
  // =========================================================================

  /**
   * Create a tenant
   *
   * @param request - Tenant creation request
   * @returns Created tenant
   */
  async createTenant(request: CreateTenantRequest): Promise<ApiResponse<CreateTenantResponse>> {
    const response = await this.client.post<CreateTenantResponse>(this.buildUrl(''), request);
    return withTenant(response);
  }

  /**
   * Get tenant by ID
   *
   * @param tenantId - Tenant ID
   * @returns Tenant information
   */
  async getTenant(tenantId: string): Promise<ApiResponse<GetTenantResponse>> {
    const response = await this.client.get<GetTenantResponse>(
      this.buildUrl(`/${this.encodePathSegment(tenantId)}`)
    );
    return withTenant(response);
  }

  /**
   * Get tenant by name
   *
   * @param name - Tenant name
   * @returns Tenant information
   */
  async getTenantByName(name: string): Promise<ApiResponse<GetTenantByNameResponse>> {
    const response = await this.client.get<GetTenantByNameResponse>(
      this.buildUrl(`/by-name/${this.encodePathSegment(name)}`)
    );
    return withTenant(response);
  }

  /**
   * List tenants
   *
   * @param request - List request with filters
   * @returns List of tenants
   */
  async listTenants(request?: ListTenantsRequest): Promise<ApiResponse<ListTenantsResponse>> {
    const filters: Record<string, string | undefined> = {};
    if (request?.selector?.matchLabels !== undefined) {
      Object.entries(request.selector.matchLabels).forEach(([k, v]) => {
        filters[`label_${k}`] = v;
      });
    }
    const response = await this.client.get<ListTenantsResponse>(this.buildUrl('', {
      page: request?.offset !== undefined && request?.limit !== undefined
        ? Math.floor(request.offset / request.limit) + 1
        : undefined,
      limit: request?.limit,
      filters,
    }));
    const tenants = response.success ? response.data?.tenants : undefined;
    if (!tenants) {
      return response;
    }
    return { ...response, data: { ...response.data, tenants: tenants.map(toTenant) } as ListTenantsResponse };
  }

  /**
   * Update a tenant
   *
   * @param request - Update request
   * @returns Updated tenant
   */
  async updateTenant(request: UpdateTenantRequest): Promise<ApiResponse<UpdateTenantResponse>> {
    const response = await this.client.put<UpdateTenantResponse>(
      this.buildUrl(`/${this.encodePathSegment(request.tenantId)}`),
      request
    );
    return withTenant(response);
  }

  /**
   * Delete a tenant
   *
   * @param tenantId - Tenant ID
   * @returns Deletion result
   */
  async deleteTenant(tenantId: string): Promise<ApiResponse<DeleteTenantResponse>> {
    return this.client.delete<DeleteTenantResponse>(
      this.buildUrl(`/${this.encodePathSegment(tenantId)}`)
    );
  }

  // =========================================================================
  // Tenant State Operations
  // =========================================================================

  /**
   * Suspend a tenant
   *
   * @param tenantId - Tenant ID
   * @returns Suspension result
   */
  async suspendTenant(tenantId: string): Promise<ApiResponse<SuspendTenantResponse>> {
    return this.client.post<SuspendTenantResponse>(
      this.buildUrl(`/${this.encodePathSegment(tenantId)}/suspend`),
      {}
    );
  }

  /**
   * Resume a suspended tenant
   *
   * @param tenantId - Tenant ID
   * @returns Resume result
   */
  async resumeTenant(tenantId: string): Promise<ApiResponse<ResumeTenantResponse>> {
    return this.client.post<ResumeTenantResponse>(
      this.buildUrl(`/${this.encodePathSegment(tenantId)}/resume`),
      {}
    );
  }

  /**
   * Create the invitation for a new tenant's first owner.
   *
   * The route is system-tenant only: an admin of any other tenant, its own
   * tenant included, is refused with 403.
   *
   * @param tenantId - Tenant ID the owner is invited to
   * @param email - Email of the tenant's first owner
   * @param expiresInSeconds - Invitation lifetime; omitted keeps the service default
   * @returns The owner invitation
   */
  async createInitialAdminInvitation(
    tenantId: string,
    email: string,
    expiresInSeconds?: number
  ): Promise<ApiResponse<CreateInitialAdminInvitationResponse>> {
    const body: CreateInitialAdminInvitationRequest = { email };
    if (expiresInSeconds !== undefined) {
      body.expiresInSeconds = expiresInSeconds;
    }
    return this.client.post<CreateInitialAdminInvitationResponse>(
      this.buildUrl(`/${this.encodePathSegment(tenantId)}/initial-admin-invitation`),
      body
    );
  }

  // =========================================================================
  // Quota Operations
  // =========================================================================

  /**
   * Get tenant quotas
   *
   * @param tenantId - Tenant ID
   * @returns Tenant quotas
   */
  async getQuotas(tenantId: string): Promise<ApiResponse<GetQuotasResponse>> {
    return this.client.get<GetQuotasResponse>(
      this.buildUrl(`/${this.encodePathSegment(tenantId)}/quotas`)
    );
  }

  /**
   * Update tenant quotas
   *
   * @param request - Update request
   * @returns Update result
   */
  async updateQuotas(request: UpdateQuotasRequest): Promise<ApiResponse<UpdateQuotasResponse>> {
    return this.client.put<UpdateQuotasResponse>(
      this.buildUrl(`/${this.encodePathSegment(request.tenantId)}/quotas`),
      {
        compute: request.compute,
        network: request.network,
        storage: request.storage,
      }
    );
  }

  /**
   * Get tenant usage
   *
   * @param tenantId - Tenant ID
   * @returns Usage information
   */
  async getUsage(tenantId: string): Promise<ApiResponse<GetUsageResponse>> {
    return this.client.get<GetUsageResponse>(
      this.buildUrl(`/${this.encodePathSegment(tenantId)}/usage`)
    );
  }

  /**
   * Check quota availability
   *
   * @param request - Check request
   * @returns Availability result
   * @throws UnsafeIntegerError when the amount answered has no exact number
   */
  async checkQuota(request: CheckQuotaRequest): Promise<ApiResponse<CheckQuotaResponse>> {
    const response = await this.client.post<CheckQuotaResponse>(
      this.buildUrl(`/${this.encodePathSegment(request.tenantId)}/quota-check`),
      { resource: request.resource, amount: request.amount }
    );
    if (!response.data) {
      return response;
    }
    return { ...response, data: decodeInt64Fields(response.data, ['amount']) };
  }

  // =========================================================================
  // DEK (Data Encryption Key) Operations
  // =========================================================================

  /**
   * Rotate tenant DEK
   *
   * @param request - Rotation request
   * @returns Rotation result
   */
  async rotateDEK(request: RotateTenantDEKRequest): Promise<ApiResponse<RotateTenantDEKResponse>> {
    return this.client.post<RotateTenantDEKResponse>(
      this.buildUrl(`/${this.encodePathSegment(request.tenantId)}/dek/rotate`),
      { background: request.background }
    );
  }

  /**
   * Get tenant DEK status
   *
   * @param tenantId - Tenant ID
   * @returns DEK status
   * @throws UnsafeIntegerError when a counter or limit has no exact number
   */
  async getDEKStatus(tenantId: string): Promise<ApiResponse<GetTenantDEKStatusResponse>> {
    const response = await this.client.get<GetTenantDEKStatusResponse>(
      this.buildUrl(`/${this.encodePathSegment(tenantId)}/dek`)
    );
    if (!response.data?.dekStatus) {
      return response;
    }
    const dekStatus = decodeInt64Fields(response.data.dekStatus, [
      'version',
      'usageCount',
      'bytesUsed',
      'maxUsageCount',
      'maxBytesUsed',
    ]);
    return { ...response, data: { ...response.data, dekStatus } };
  }

  // =========================================================================
  // Barrier Operations
  // =========================================================================

  /**
   * Initialise the tenant's barrier.
   *
   * A daemon with no barrier refuses the call, and any daemon refuses a
   * non-zero threshold or shares: the barrier has no key shares. The refusal
   * reaches the caller.
   *
   * @param tenantId - Tenant ID
   * @param request - Omit it; see InitTenantBarrierRequest
   * @returns Operation status (the server answers 201)
   */
  async initBarrier(
    tenantId: string,
    request: InitTenantBarrierRequest = {}
  ): Promise<ApiResponse<InitTenantBarrierResponse>> {
    return this.client.post<InitTenantBarrierResponse>(
      this.buildUrl(`/${this.encodePathSegment(tenantId)}/barrier/init`),
      { threshold: request.threshold ?? 0, shares: request.shares ?? 0 }
    );
  }

  /**
   * Unseal the tenant's barrier.
   *
   * @param tenantId - Tenant ID
   * @param request - The base64 unseal key; it is sent, never logged
   * @returns Operation status
   */
  async unsealBarrier(
    tenantId: string,
    request: UnsealTenantBarrierRequest
  ): Promise<ApiResponse<UnsealTenantBarrierResponse>> {
    return this.client.post<UnsealTenantBarrierResponse>(
      this.buildUrl(`/${this.encodePathSegment(tenantId)}/barrier/unseal`),
      { key: request.key }
    );
  }

  /**
   * Seal the tenant's barrier. Reads and writes in the tenant's namespace
   * fail until it is unsealed again.
   *
   * @param tenantId - Tenant ID
   * @returns Operation status
   */
  async sealBarrier(tenantId: string): Promise<ApiResponse<SealTenantBarrierResponse>> {
    return this.client.post<SealTenantBarrierResponse>(
      this.buildUrl(`/${this.encodePathSegment(tenantId)}/barrier/seal`)
    );
  }

  // =========================================================================
  // Admin Operations
  // =========================================================================

  /**
   * Sync tenants (admin operation)
   *
   * @returns Sync result
   */
  async syncTenants(): Promise<ApiResponse<SyncTenantsResponse>> {
    return this.client.post<SyncTenantsResponse>(this.buildUrl('/sync'), {});
  }
}
