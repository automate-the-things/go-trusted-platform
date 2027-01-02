/**
 * Tenant Service
 *
 * Provides operations for multi-tenant platform management: lifecycle, quotas, keys and barriers.
 */

import type { ApiClient } from '../client/api-client.js';
import type { Transport } from '../transport/transport.js';
import type { ApiResponse, RequestBody } from '../types/api.js';
import { BaseService } from './base-service.js';
import { encodeTextBytes } from './wire-bytes.js';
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
 * The isolation class words of a served tenant: the web service writes the
 * proto TenantIsolationClass enum by its protojson name, the daemon the word
 * the SDK type declares.
 */
const SERVED_ISOLATION_CLASS: ReadonlyMap<unknown, TenantIsolationClass> = new Map<
  unknown,
  TenantIsolationClass
>([
  ['TENANT_ISOLATION_CLASS_SHARED_NETWORK', 'shared-network'],
  ['TENANT_ISOLATION_CLASS_DEDICATED_CLUSTER', 'dedicated-cluster'],
  ['shared-network', 'shared-network'],
  ['dedicated-cluster', 'dedicated-cluster'],
]);

/** Proto enum name of each class: every REST server reads a class by it. */
const REQUESTED_ISOLATION_CLASS: ReadonlyMap<string, string> = new Map([
  ['shared-network', 'TENANT_ISOLATION_CLASS_SHARED_NETWORK'],
  ['dedicated-cluster', 'TENANT_ISOLATION_CLASS_DEDICATED_CLUSTER'],
]);

/**
 * The body of a creation. The class goes as isolation_class, the name both the
 * web service and the daemon read. A word that names no class goes as it is,
 * and the server refuses it.
 */
function toCreateBody(request: CreateTenantRequest): RequestBody {
  const { isolationClass, ...body } = request;
  if (isolationClass === undefined) {
    return request;
  }
  return {
    ...body,
    isolation_class: REQUESTED_ISOLATION_CLASS.get(isolationClass) ?? isolationClass,
  };
}

/** Starts the message of every refusal of a class that names none. */
const INVALID_ISOLATION_CLASS = 'invalid tenant isolation class';

/**
 * A creation no server can do: it has no name, and a class that names none. A
 * server that reads the class refuses the class; an older one ignores it and
 * refuses the missing name.
 */
const ISOLATION_CLASS_QUESTION: RequestBody = { name: '', isolation_class: '-1' };

/** The failure of a creation whose class the server would have ignored. */
const ISOLATION_CLASS_UNSUPPORTED: ApiResponse<never> = {
  success: false,
  error: {
    code: 'FAILED_PRECONDITION',
    message: 'the server does not support tenant isolation classes, so the tenant was not created',
  },
};

const QUOTA_FIELDS = ['computeQuota', 'networkQuota', 'storageQuota'];

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/** Returns a copy whose own field names are camelCase; values are untouched. */
function camelFields(served: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(served).map(([name, value]) => [
      name.replace(/_([a-z])/g, (_match, letter: string) => letter.toUpperCase()),
      value,
    ])
  );
}

/**
 * Returns a served tenant under the SDK's field names, with the SDK's word for
 * its isolation class. The daemon writes snake_case names, the web service
 * camelCase ones. The unspecified class, and a name the SDK does not know, is
 * left out.
 */
function toTenant(served: object): Tenant {
  const { isolationClass: name, ...tenant } = camelFields(served as Record<string, unknown>);
  for (const field of QUOTA_FIELDS) {
    const quota = tenant[field];
    if (isRecord(quota)) {
      tenant[field] = camelFields(quota);
    }
  }
  const isolationClass = SERVED_ISOLATION_CLASS.get(name);
  if (isolationClass !== undefined) {
    tenant.isolationClass = isolationClass;
  }
  return tenant as unknown as Tenant;
}

/**
 * Applies toTenant to the tenant of a successful reply. The web service wraps
 * it in `tenant`; the daemon answers with the bare tenant, which is wrapped
 * here. Any other reply is returned as it is.
 */
function withTenant<T extends { tenant?: Tenant }>(response: ApiResponse<T>): ApiResponse<T> {
  const data: unknown = response.data;
  if (!response.success || !isRecord(data)) {
    return response;
  }
  if (isRecord(data.tenant)) {
    return { ...response, data: { ...data, tenant: toTenant(data.tenant) } as unknown as T };
  }
  if (typeof data.id === 'string') {
    return { ...response, data: { tenant: toTenant(data) } as unknown as T };
  }
  return response;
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
   * Create a tenant. A request that names an isolation class is sent only to a
   * server that reads the class: an older one would ignore it and create the
   * tenant without one.
   *
   * @param request - Tenant creation request
   * @returns Created tenant
   */
  async createTenant(request: CreateTenantRequest): Promise<ApiResponse<CreateTenantResponse>> {
    if (request.isolationClass !== undefined) {
      const refusal = await this.isolationClassRefusal();
      if (refusal !== undefined) {
        return refusal;
      }
    }
    const response = await this.client.post<CreateTenantResponse>(
      this.buildUrl(''),
      toCreateBody(request)
    );
    return withTenant(response);
  }

  /**
   * Returns why a creation with an isolation class must not be sent, or
   * undefined when the server reads the class.
   */
  private async isolationClassRefusal(): Promise<ApiResponse<never> | undefined> {
    const { success, error } = await this.client.post<never>(
      this.buildUrl(''),
      ISOLATION_CLASS_QUESTION
    );
    if (error?.message.includes(INVALID_ISOLATION_CLASS) === true) {
      return undefined;
    }
    if (success || error === undefined || error.status === 400) {
      return ISOLATION_CLASS_UNSUPPORTED;
    }
    return { success, error };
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
   * Initialise the tenant's barrier with the operator's passphrase; the same
   * passphrase unseals it.
   *
   * A daemon with no barrier refuses the call, and any daemon refuses one
   * without a passphrase or with a non-zero threshold or shares: the barrier
   * has no key shares. The refusal reaches the caller.
   *
   * @param tenantId - Tenant ID
   * @param request - The passphrase as typed; it is sent as base64, never logged
   * @returns Operation status (the server answers 201)
   */
  async initBarrier(
    tenantId: string,
    request: InitTenantBarrierRequest = {}
  ): Promise<ApiResponse<InitTenantBarrierResponse>> {
    return this.client.post<InitTenantBarrierResponse>(
      this.buildUrl(`/${this.encodePathSegment(tenantId)}/barrier/init`),
      {
        // passphrase is a bytes field, which protojson reads as base64.
        ...(request.passphrase !== undefined && { passphrase: encodeTextBytes(request.passphrase) }),
        threshold: request.threshold ?? 0,
        shares: request.shares ?? 0,
      }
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
