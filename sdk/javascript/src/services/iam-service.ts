/**
 * IAM (Identity and Access Management) Service
 *
 * Provides operations for users, roles, groups, tenants, policies, and applications.
 */

import type { ApiClient } from '../client/api-client.js';
import { ErrorCode } from '../errors/types.js';
import type { Transport } from '../transport/transport.js';
import { errorResponse, type ApiResponse } from '../types/api.js';
import { BaseService } from './base-service.js';
import type {
  // User types
  CreateIAMUserRequest,
  ListIAMUsersRequest,
  UpdateIAMUserRequest,
  IAMUserResponse,
  ListIAMUsersResponse,
  DeleteIAMUserResponse,
  // Role types
  CreateIAMRoleRequest,
  ListIAMRolesRequest,
  UpdateIAMRoleRequest,
  AssignIAMRoleRequest,
  RevokeIAMRoleRequest,
  IAMRoleResponse,
  ListIAMRolesResponse,
  DeleteIAMRoleResponse,
  AssignIAMRoleResponse,
  RevokeIAMRoleResponse,
  // Group types
  CreateIAMGroupRequest,
  ListIAMGroupsRequest,
  UpdateIAMGroupRequest,
  AddGroupMemberRequest,
  RemoveGroupMemberRequest,
  IAMGroupResponse,
  ListIAMGroupsResponse,
  DeleteIAMGroupResponse,
  AddGroupMemberResponse,
  RemoveGroupMemberResponse,
  // Authentication types
  AuthenticateIAMRequest,
  AuthenticateIAMResponse,
  CheckIAMPermissionRequest,
  CheckIAMPermissionResponse,
  VerifyIAMTokenRequest,
  VerifyIAMTokenResponse,
  // Tenant types
  CreateIAMTenantRequest,
  ListIAMTenantsRequest,
  UpdateIAMTenantRequest,
  IAMTenantResponse,
  ListIAMTenantsResponse,
  DeleteIAMTenantResponse,
  // Policy types
  IAMPolicy,
  CreateIAMPolicyRequest,
  ListIAMPoliciesRequest,
  UpdateIAMPolicyRequest,
  ValidateIAMPolicyRequest,
  ValidateIAMPolicyResponse,
  TestIAMPolicyRequest,
  TestIAMPolicyResponse,
  IAMPolicyResponse,
  ListIAMPoliciesResponse,
  DeleteIAMPolicyResponse,
  // Application types
  IAMApp,
  RegisterIAMAppRequest,
  ListIAMAppsRequest,
  UpdateIAMAppRequest,
  RotateIAMAppSecretResponse,
  IAMAppResponse,
  ListIAMAppsResponse,
  DeleteIAMAppResponse,
} from '../types/iam.js';

const BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/**
 * Returns the text a base64 policy spec encodes, or the value unchanged when
 * it is not base64 of UTF-8 text. Plain policy YAML always carries a ':' or
 * whitespace, which base64 cannot, so a plain spec is never mistaken for one.
 */
export function decodeIAMPolicySpec(value: string): string {
  if (value === '' || !BASE64_RE.test(value)) {
    return value;
  }
  try {
    const binary = atob(value);
    const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    // eslint-disable-next-line no-control-regex
    return /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(text) ? value : text;
  } catch {
    return value;
  }
}

/**
 * Puts a policy's spec, from specYaml or spec_yaml, into specYaml as plain
 * YAML. The single-policy reads (get, create, update) go through this one
 * decoder: transports that carry spec_yaml as protobuf bytes send base64,
 * the REST handler sends the text, and decodeIAMPolicySpec tells them apart.
 */
function normalizePolicySpec(policy: IAMPolicy): IAMPolicy {
  const raw = policy as IAMPolicy & { spec_yaml?: unknown };
  const spec = typeof raw.specYaml === 'string' ? raw.specYaml : raw.spec_yaml;
  if (typeof spec !== 'string') {
    return policy;
  }
  return { ...policy, specYaml: decodeIAMPolicySpec(spec) };
}

/**
 * The REST handler answers a policy write with the bare snake_case
 * PolicyResponse (name, tenant_id, spec_yaml, created_at, ...); callers read
 * IAMPolicyResponse.policy in camelCase. A reply already wrapped in `policy`
 * keeps its wrapper. A failed reply passes through unchanged.
 */
function toPolicyResponse(res: ApiResponse<IAMPolicyResponse>): ApiResponse<IAMPolicyResponse> {
  if (!res.success || !res.data || typeof res.data !== 'object') {
    return res;
  }
  const outer = res.data as unknown as Record<string, unknown>;
  const wrapped = outer.policy !== null && typeof outer.policy === 'object';
  const raw = (wrapped ? outer.policy : outer) as Record<string, unknown>;
  const str = (camel: string, snake: string): string => {
    const v = raw[camel] ?? raw[snake];
    return typeof v === 'string' ? v : '';
  };
  const policy: IAMPolicy = {
    name: str('name', 'name'),
    tenantId: str('tenantId', 'tenant_id'),
    priority: typeof raw.priority === 'number' ? raw.priority : 0,
    specYaml: str('specYaml', 'spec_yaml'),
    createdAt: str('createdAt', 'created_at'),
    updatedAt: str('updatedAt', 'updated_at'),
  };
  if (typeof raw.description === 'string') {
    policy.description = raw.description;
  }
  if (raw.labels !== null && typeof raw.labels === 'object') {
    policy.labels = raw.labels as Record<string, string>;
  }
  const timestamp = typeof outer.timestamp === 'string' ? outer.timestamp : '';
  return { ...res, data: { policy: normalizePolicySpec(policy), timestamp } };
}

/**
 * The REST handler answers an app update with the bare snake_case
 * AppResponse (client_id, tenant_id, name, redirect_uris, grant_types,
 * response_types, resource_prefix, created_at, updated_at); callers read
 * IAMAppResponse.app in camelCase. A reply already wrapped in `app` keeps
 * its wrapper. A failed reply passes through unchanged.
 */
function toAppResponse(res: ApiResponse<IAMAppResponse>): ApiResponse<IAMAppResponse> {
  if (!res.success || !res.data || typeof res.data !== 'object') {
    return res;
  }
  const outer = res.data as unknown as Record<string, unknown>;
  const wrapped = outer.app !== null && typeof outer.app === 'object';
  const raw = (wrapped ? outer.app : outer) as Record<string, unknown>;
  const str = (camel: string, snake: string): string => {
    const v = raw[camel] ?? raw[snake];
    return typeof v === 'string' ? v : '';
  };
  const list = (camel: string, snake: string): string[] => {
    const v = raw[camel] ?? raw[snake];
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
  };
  const app: IAMApp = {
    clientId: str('clientId', 'client_id'),
    tenantId: str('tenantId', 'tenant_id'),
    name: str('name', 'name'),
    redirectUris: list('redirectUris', 'redirect_uris'),
    grantTypes: list('grantTypes', 'grant_types'),
    responseTypes: list('responseTypes', 'response_types'),
    createdAt: str('createdAt', 'created_at'),
    updatedAt: str('updatedAt', 'updated_at'),
  };
  const prefix = raw.resourcePrefix ?? raw.resource_prefix;
  if (typeof prefix === 'string') {
    app.resourcePrefix = prefix;
  }
  const timestamp = typeof outer.timestamp === 'string' ? outer.timestamp : '';
  return { ...res, data: { app, timestamp } };
}

/**
 * IAM Service class
 *
 * @example
 * ```typescript
 * const client = new PlatformClient({ baseUrl: 'https://api.example.com' });
 *
 * // Create a user
 * const user = await client.iam.createUser({
 *   tenantId: 'tenant-1',
 *   email: 'user@example.com',
 *   name: 'John Doe',
 *   roles: ['admin'],
 * });
 *
 * // Check permission
 * const permission = await client.iam.checkPermission({
 *   tenantId: 'tenant-1',
 *   subjectId: user.data.user.id,
 *   action: 'read',
 *   resource: '/api/v1/secrets/*',
 * });
 * ```
 */
/** ApiResponse error code testPolicy returns when the server's answer carries no boolean decision. */
export const MISSING_POLICY_DECISION = 'MISSING_POLICY_DECISION';

/**
 * ApiResponse error code validatePolicy returns when the server answered
 * success with a reply that is not a validation result: no boolean valid,
 * errors that are not a list of strings, or a valid answer that lists
 * errors. Such a reply must never be shown as a valid policy.
 */
export const MALFORMED_POLICY_VALIDATION = 'MALFORMED_POLICY_VALIDATION';

/**
 * ApiResponse error code rotateAppSecret returns when the server answered
 * success but delivered no usable replacement secret. The rotation may still
 * have happened server-side, so the caller must not retry blindly.
 */
export const MISSING_ROTATED_SECRET = 'MISSING_ROTATED_SECRET';

export class IAMService extends BaseService {
  /**
   * Creates a new IAM service instance
   *
   * @param client - The API client to use for requests
   */
  constructor(client: Transport | ApiClient) {
    super(client, '/v1/iam');
  }

  // =========================================================================
  // User Operations
  // =========================================================================

  /**
   * Create a user
   *
   * Posts to the tenant-scoped endpoint `/iam/tenants/{tenantId}/users`
   * to match the platform's tenant-routed REST contract. The tenantId
   * field on the request body is preserved for backwards compatibility
   * with consumers that inspect the wire payload directly.
   */
  async createUser(request: CreateIAMUserRequest): Promise<ApiResponse<IAMUserResponse>> {
    return this.client.post<IAMUserResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/users`),
      request
    );
  }

  /**
   * Get user by ID
   */
  async getUser(tenantId: string, userId: string): Promise<ApiResponse<IAMUserResponse>> {
    return this.client.get<IAMUserResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(tenantId)}/users/${this.encodePathSegment(userId)}`)
    );
  }

  /**
   * List users
   */
  async listUsers(request: ListIAMUsersRequest): Promise<ApiResponse<ListIAMUsersResponse>> {
    return this.client.get<ListIAMUsersResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/users`, {
        page: request.page,
        limit: request.pageSize,
        filters: {
          email: request.emailFilter,
          role: request.roleFilter,
          group: request.groupFilter,
        },
      })
    );
  }

  /**
   * Update a user
   */
  async updateUser(request: UpdateIAMUserRequest): Promise<ApiResponse<IAMUserResponse>> {
    return this.client.put<IAMUserResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/users/${this.encodePathSegment(request.userId)}`),
      request
    );
  }

  /**
   * Delete a user
   */
  async deleteUser(tenantId: string, userId: string): Promise<ApiResponse<DeleteIAMUserResponse>> {
    return this.client.delete<DeleteIAMUserResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(tenantId)}/users/${this.encodePathSegment(userId)}`)
    );
  }

  // =========================================================================
  // Role Operations
  // =========================================================================

  /**
   * Create a role
   */
  async createRole(request: CreateIAMRoleRequest): Promise<ApiResponse<IAMRoleResponse>> {
    return this.client.post<IAMRoleResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/roles`),
      request
    );
  }

  /**
   * Get role by ID
   */
  async getRole(tenantId: string, roleId: string): Promise<ApiResponse<IAMRoleResponse>> {
    return this.client.get<IAMRoleResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(tenantId)}/roles/${this.encodePathSegment(roleId)}`)
    );
  }

  /**
   * List roles
   */
  async listRoles(request: ListIAMRolesRequest): Promise<ApiResponse<ListIAMRolesResponse>> {
    return this.client.get<ListIAMRolesResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/roles`, {
        page: request.page,
        limit: request.pageSize,
      })
    );
  }

  /**
   * Update a role
   */
  async updateRole(request: UpdateIAMRoleRequest): Promise<ApiResponse<IAMRoleResponse>> {
    return this.client.put<IAMRoleResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/roles/${this.encodePathSegment(request.roleId)}`),
      request
    );
  }

  /**
   * Delete a role
   */
  async deleteRole(tenantId: string, roleId: string): Promise<ApiResponse<DeleteIAMRoleResponse>> {
    return this.client.delete<DeleteIAMRoleResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(tenantId)}/roles/${this.encodePathSegment(roleId)}`)
    );
  }

  /**
   * Assign role to user
   */
  async assignRole(request: AssignIAMRoleRequest): Promise<ApiResponse<AssignIAMRoleResponse>> {
    return this.client.post<AssignIAMRoleResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/users/${this.encodePathSegment(request.userId)}/roles/${this.encodePathSegment(request.roleId)}`)
    );
  }

  /**
   * Revoke role from user
   */
  async revokeRole(request: RevokeIAMRoleRequest): Promise<ApiResponse<RevokeIAMRoleResponse>> {
    return this.client.delete<RevokeIAMRoleResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/users/${this.encodePathSegment(request.userId)}/roles/${this.encodePathSegment(request.roleId)}`)
    );
  }

  // =========================================================================
  // Group Operations
  // =========================================================================

  /**
   * Create a group
   */
  async createGroup(request: CreateIAMGroupRequest): Promise<ApiResponse<IAMGroupResponse>> {
    return this.client.post<IAMGroupResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/groups`),
      request
    );
  }

  /**
   * Get group by ID
   */
  async getGroup(tenantId: string, groupId: string): Promise<ApiResponse<IAMGroupResponse>> {
    return this.client.get<IAMGroupResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(tenantId)}/groups/${this.encodePathSegment(groupId)}`)
    );
  }

  /**
   * List groups
   */
  async listGroups(request: ListIAMGroupsRequest): Promise<ApiResponse<ListIAMGroupsResponse>> {
    return this.client.get<ListIAMGroupsResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/groups`, {
        page: request.page,
        limit: request.pageSize,
      })
    );
  }

  /**
   * Update a group
   */
  async updateGroup(request: UpdateIAMGroupRequest): Promise<ApiResponse<IAMGroupResponse>> {
    return this.client.put<IAMGroupResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/groups/${this.encodePathSegment(request.groupId)}`),
      request
    );
  }

  /**
   * Delete a group
   */
  async deleteGroup(tenantId: string, groupId: string): Promise<ApiResponse<DeleteIAMGroupResponse>> {
    return this.client.delete<DeleteIAMGroupResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(tenantId)}/groups/${this.encodePathSegment(groupId)}`)
    );
  }

  /**
   * Add member to group
   */
  async addGroupMember(request: AddGroupMemberRequest): Promise<ApiResponse<AddGroupMemberResponse>> {
    // Server route: POST /api/v1/iam/tenants/{tenant}/groups/{id}/members/{user}, no body.
    return this.client.post<AddGroupMemberResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/groups/${this.encodePathSegment(request.groupId)}/members/${this.encodePathSegment(request.userId)}`)
    );
  }

  /**
   * Remove member from group
   */
  async removeGroupMember(request: RemoveGroupMemberRequest): Promise<ApiResponse<RemoveGroupMemberResponse>> {
    return this.client.delete<RemoveGroupMemberResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/groups/${this.encodePathSegment(request.groupId)}/members/${this.encodePathSegment(request.userId)}`)
    );
  }

  // =========================================================================
  // Authentication Operations
  // =========================================================================

  /**
   * Authenticate user
   */
  async authenticate(request: AuthenticateIAMRequest): Promise<ApiResponse<AuthenticateIAMResponse>> {
    return this.client.post<AuthenticateIAMResponse>(this.buildUrl('/auth'), request);
  }

  /**
   * Check permission
   */
  async checkPermission(request: CheckIAMPermissionRequest): Promise<ApiResponse<CheckIAMPermissionResponse>> {
    // Server route: POST /api/v1/iam/tenants/{tenant}/permissions/check with
    // CheckPermissionRequest's snake_case body (rest/iam/types.go).
    const body: Record<string, unknown> = {
      subject_id: request.subjectId,
      action: request.action,
      resource: request.resource,
    };
    if (request.roles?.length) {
      body.roles = request.roles;
    }
    if (request.groups?.length) {
      body.groups = request.groups;
    }
    if (request.context) {
      body.context = request.context;
    }
    if (request.attributes) {
      body.attributes = request.attributes;
    }
    const res = await this.client.post<CheckPermissionWire>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/permissions/check`),
      body
    );
    // A transport failure is returned as it is; it carries no verdict.
    if (!res.success) {
      return res as unknown as ApiResponse<CheckIAMPermissionResponse>;
    }
    // A success with no boolean verdict (a bare JSON null, an empty or
    // non-JSON body, or a null payload unwrapped to {}) is not a denial: it
    // is an answer the server never gave.
    const w: CheckPermissionWire | null | undefined =
      res.data !== null && typeof res.data === 'object' ? res.data : undefined;
    if (!w || typeof w.allowed !== 'boolean') {
      return {
        success: false,
        error: {
          code: ErrorCode.PARSE_ERROR,
          message: 'the permission check answered no allowed verdict',
        },
      };
    }
    // exactOptionalPropertyTypes: set the optional fields only when present.
    const data: CheckIAMPermissionResponse = {
      allowed: w.allowed,
    };
    if (typeof w.timestamp === 'string' && w.timestamp !== '') {
      data.timestamp = w.timestamp;
    }
    const matchedPolicy = w.matched_policy ?? w.matchedPolicy;
    const matchedRule = w.matched_rule ?? w.matchedRule;
    const evaluationTimeNs = w.evaluation_time_ns ?? w.evaluationTimeNs;
    if (matchedPolicy !== undefined) {
      data.matchedPolicy = matchedPolicy;
    }
    if (matchedRule !== undefined) {
      data.matchedRule = matchedRule;
    }
    if (w.reason !== undefined) {
      data.reason = w.reason;
    }
    if (evaluationTimeNs !== undefined) {
      data.evaluationTimeNs = evaluationTimeNs;
    }
    return { ...res, data };
  }

  /**
   * Verify a token against the caller's tenant (POST /v1/iam/tokens/verify).
   *
   * A token of another tenant answers valid=false with reason
   * `foreign_tenant` and no claims. A server with no token verifier answers
   * 503, which is returned as it is.
   *
   * @param request - The token to verify
   * @returns The verdict; `userId` holds the token's subject
   */
  async verifyToken(request: VerifyIAMTokenRequest): Promise<ApiResponse<VerifyIAMTokenResponse>> {
    const res = await this.client.post<VerifyTokenWire>(this.buildUrl('/tokens/verify'), {
      token: request.token,
    });
    // A refusal (503 with no verifier, 400, 401) carries no verdict.
    if (!res.success) {
      return res as unknown as ApiResponse<VerifyIAMTokenResponse>;
    }
    const w: VerifyTokenWire | null | undefined =
      res.data !== null && typeof res.data === 'object' ? res.data : undefined;
    if (!w || typeof w.valid !== 'boolean') {
      return {
        success: false,
        error: {
          code: ErrorCode.PARSE_ERROR,
          message: 'the token verification answered no valid verdict',
        },
      };
    }
    // exactOptionalPropertyTypes: set the optional fields only when present.
    const data: VerifyIAMTokenResponse = { valid: w.valid };
    if (w.reason !== undefined && w.reason !== '') {
      data.reason = w.reason;
    }
    if (w.subject !== undefined && w.subject !== '') {
      data.userId = w.subject;
    }
    if (w.tenant_id !== undefined && w.tenant_id !== '') {
      data.tenantId = w.tenant_id;
    }
    if (w.scopes !== undefined) {
      data.scopes = w.scopes;
    }
    if (w.roles !== undefined) {
      data.roles = w.roles;
    }
    if (w.expires_at !== undefined && w.expires_at !== 0) {
      data.expiresAt = w.expires_at;
    }
    return { ...res, data };
  }

  // =========================================================================
  // Tenant Operations
  // =========================================================================

  /**
   * Create a tenant
   */
  async createTenant(request: CreateIAMTenantRequest): Promise<ApiResponse<IAMTenantResponse>> {
    return this.client.post<IAMTenantResponse>(this.buildUrl('/tenants'), request);
  }

  /**
   * Get tenant by ID
   */
  async getTenant(tenantId: string): Promise<ApiResponse<IAMTenantResponse>> {
    return this.client.get<IAMTenantResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(tenantId)}`)
    );
  }

  /**
   * List tenants
   */
  async listTenants(request?: ListIAMTenantsRequest): Promise<ApiResponse<ListIAMTenantsResponse>> {
    const res = await this.client.get<ListIAMTenantsResponse>(this.buildUrl('/tenants', {
      page: request?.page,
      limit: request?.pageSize,
      filters: { offset: request?.offset },
    }));
    if (!res.success || !res.data) {
      return res;
    }
    // ListIAMTenantsResponse.total is an int64: the server's protojson writer
    // encodes it as a decimal string. Normalise it to a number; a value that
    // is not a whole non-negative number is dropped, not guessed.
    const data = res.data as Omit<ListIAMTenantsResponse, 'total'> & { total?: unknown };
    const wire: unknown = data.total;
    let total: number | undefined;
    if (typeof wire === 'number') {
      total = wire;
    } else if (typeof wire === 'string' && /^\d+$/.test(wire.trim())) {
      total = Number(wire.trim());
    }
    const normalised = { ...data } as ListIAMTenantsResponse;
    if (total !== undefined && Number.isSafeInteger(total) && total >= 0) {
      normalised.total = total;
    } else {
      delete (normalised as { total?: number }).total;
    }
    return { ...res, data: normalised };
  }

  /**
   * Update a tenant
   */
  async updateTenant(request: UpdateIAMTenantRequest): Promise<ApiResponse<IAMTenantResponse>> {
    return this.client.put<IAMTenantResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}`),
      request
    );
  }

  /**
   * Delete a tenant
   */
  async deleteTenant(tenantId: string): Promise<ApiResponse<DeleteIAMTenantResponse>> {
    return this.client.delete<DeleteIAMTenantResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(tenantId)}`)
    );
  }

  // =========================================================================
  // Policy Operations
  // =========================================================================

  /**
   * Create a policy
   */
  async createPolicy(request: CreateIAMPolicyRequest): Promise<ApiResponse<IAMPolicyResponse>> {
    // POST /v1/iam/tenants/{tenantId}/policies: the body is the snake_case
    // CreatePolicyRequest the server decodes (spec_yaml is required). A spec
    // as listPolicies returns it (base64) is sent as its YAML text, so a
    // listed policy can be passed straight back.
    const res = await this.client.post<IAMPolicyResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/policies`),
      {
        tenant_id: request.tenantId,
        name: request.name,
        description: request.description,
        priority: request.priority,
        spec_yaml: decodeIAMPolicySpec(request.specYaml),
        labels: request.labels,
      }
    );
    return toPolicyResponse(res);
  }

  /**
   * Get policy by name
   */
  async getPolicy(tenantId: string, policyName: string): Promise<ApiResponse<IAMPolicyResponse>> {
    // Same decoding as list and the writes: the spec comes back as plain YAML.
    return toPolicyResponse(
      await this.client.get<IAMPolicyResponse>(
        this.buildUrl(`/tenants/${this.encodePathSegment(tenantId)}/policies/${this.encodePathSegment(policyName)}`)
      )
    );
  }

  /**
   * List policies
   */
  async listPolicies(request: ListIAMPoliciesRequest): Promise<ApiResponse<ListIAMPoliciesResponse>> {
    const response = await this.client.get<ListIAMPoliciesResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/policies`, {
        page: request.page,
        limit: request.pageSize,
      })
    );
    // The listing keeps its published contract: each spec is returned as
    // the list route sends it (the protobuf bytes, base64-encoded). Callers
    // that want the YAML text decode it with decodeIAMPolicySpec.
    return response;
  }

  /**
   * Update a policy
   */
  async updatePolicy(request: UpdateIAMPolicyRequest): Promise<ApiResponse<IAMPolicyResponse>> {
    // PUT /v1/iam/tenants/{tenantId}/policies/{policyName}: the body is the
    // snake_case UpdatePolicyRequest the server decodes; the policy name
    // travels in the path only.
    const res = await this.client.put<IAMPolicyResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/policies/${this.encodePathSegment(request.policyName)}`),
      {
        tenant_id: request.tenantId,
        description: request.description,
        priority: request.priority,
        // A listed (base64) spec is sent as its YAML text, as in create.
        spec_yaml: request.specYaml === undefined ? undefined : decodeIAMPolicySpec(request.specYaml),
        labels: request.labels,
      }
    );
    return toPolicyResponse(res);
  }

  /**
   * Delete a policy
   */
  async deletePolicy(tenantId: string, policyName: string): Promise<ApiResponse<DeleteIAMPolicyResponse>> {
    return this.client.delete<DeleteIAMPolicyResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(tenantId)}/policies/${this.encodePathSegment(policyName)}`)
    );
  }

  /**
   * Validate a policy: POST /v1/iam/tenants/{tenant}/policies/validate with
   * the snake_case body the server decodes ({tenant_id, spec_yaml}).
   */
  async validatePolicy(request: ValidateIAMPolicyRequest): Promise<ApiResponse<ValidateIAMPolicyResponse>> {
    const res = await this.client.post<ValidateIAMPolicyResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/policies/validate`),
      { tenant_id: request.tenantId, spec_yaml: decodeIAMPolicySpec(request.specYaml) }
    );
    // A failed reply carries no result to check: pass it through.
    if (!res.success) {
      return res;
    }
    // Every success is checked: a reply without a boolean valid, with
    // errors that are not strings, or valid with errors listed is not a
    // validation result, and is reported rather than shown as valid.
    const raw = (res.data !== null && typeof res.data === 'object' ? res.data : {}) as Record<string, unknown>;
    const errors = raw.errors ?? [];
    const malformed = (message: string) =>
      errorResponse<ValidateIAMPolicyResponse>({ code: MALFORMED_POLICY_VALIDATION, message });
    if (typeof raw.valid !== 'boolean') {
      return malformed('policy validation response carries no valid decision');
    }
    if (!Array.isArray(errors) || !errors.every((e) => typeof e === 'string')) {
      return malformed('policy validation response errors are not a list of strings');
    }
    if (raw.valid && errors.length > 0) {
      return malformed('policy validation response is valid but lists errors');
    }
    const data: ValidateIAMPolicyResponse = {
      valid: raw.valid,
      timestamp: typeof raw.timestamp === 'string' ? raw.timestamp : '',
    };
    if (errors.length > 0) {
      data.errors = errors;
    }
    return { ...res, data };
  }

  /**
   * Test a policy: POST /v1/iam/tenants/{tenant}/policies/test with the
   * snake_case body the server decodes ({tenant_id, policy_name, subject_id, roles, groups,
   * action, resource, context, attributes}). Omitted optional fields stay
   * undefined and drop out of the JSON. policyName is optional: a caller
   * that names a policy opts into evaluating the case against that one
   * policy; a request without one is sent as before, without policy_name,
   * and the server answers it.
   */
  async testPolicy(request: TestIAMPolicyRequest): Promise<ApiResponse<TestIAMPolicyResponse>> {
    const policyName =
      typeof request.policyName === 'string' && request.policyName.trim() !== '' ? request.policyName : undefined;
    const res = await this.client.post<TestIAMPolicyResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/policies/test`),
      {
        tenant_id: request.tenantId,
        policy_name: policyName,
        subject_id: request.subjectId,
        roles: request.roles,
        groups: request.groups,
        action: request.action,
        resource: request.resource,
        context: request.context,
        attributes: request.attributes,
      }
    );
    // A failed reply carries no decision to check: pass it through.
    if (!res.success) {
      return res;
    }
    // The server answers in snake_case (matched_policy, matched_rule,
    // evaluation_time_ns); callers read the camelCase fields. JSON null or an
    // empty body is as missing a decision as {}: every success is checked.
    const raw = (res.data !== null && typeof res.data === 'object' ? res.data : {}) as Record<string, unknown>;
    const opt = (camel: string, snake: string): string | undefined => {
      const v = raw[camel] ?? raw[snake];
      return typeof v === 'string' && v !== '' ? v : undefined;
    };
    // A missing decision is not a deny: report it rather than guess.
    if (typeof raw.allowed !== 'boolean') {
      return errorResponse({
        code: MISSING_POLICY_DECISION,
        message: 'policy test response carries no allowed decision',
      });
    }
    const ns = raw.evaluationTimeNs ?? raw.evaluation_time_ns;
    const data: TestIAMPolicyResponse = {
      allowed: raw.allowed,
      timestamp: typeof raw.timestamp === 'string' ? raw.timestamp : '',
    };
    const matchedPolicy = opt('matchedPolicy', 'matched_policy');
    if (matchedPolicy !== undefined) {
      data.matchedPolicy = matchedPolicy;
    }
    const matchedRule = opt('matchedRule', 'matched_rule');
    if (matchedRule !== undefined) {
      data.matchedRule = matchedRule;
    }
    if (typeof ns === 'number') {
      data.evaluationTimeNs = ns;
    }
    return { ...res, data };
  }

  // =========================================================================
  // Application Operations
  // =========================================================================

  /**
   * Register an application
   */
  async registerApp(request: RegisterIAMAppRequest): Promise<ApiResponse<IAMAppResponse>> {
    return this.client.post<IAMAppResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/apps`),
      request
    );
  }

  /**
   * Get application by client ID
   */
  async getApp(tenantId: string, clientId: string): Promise<ApiResponse<IAMAppResponse>> {
    return this.client.get<IAMAppResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(tenantId)}/apps/${this.encodePathSegment(clientId)}`)
    );
  }

  /**
   * List applications
   */
  async listApps(request: ListIAMAppsRequest): Promise<ApiResponse<ListIAMAppsResponse>> {
    return this.client.get<ListIAMAppsResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/apps`, {
        page: request.page,
        limit: request.pageSize,
      })
    );
  }

  /**
   * Update an application
   */
  async updateApp(request: UpdateIAMAppRequest): Promise<ApiResponse<IAMAppResponse>> {
    // PUT /v1/iam/tenants/{tenantId}/apps/{clientId} decodes the server's
    // snake_case UpdateAppRequest (tenant_id, name, redirect_uris, grant_types,
    // response_types, resource_prefix); the client ID travels in the path only.
    // The reply is the bare snake_case AppResponse; toAppResponse maps it.
    const res = await this.client.put<IAMAppResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/apps/${this.encodePathSegment(request.clientId)}`),
      {
        tenant_id: request.tenantId,
        name: request.name,
        redirect_uris: request.redirectUris,
        grant_types: request.grantTypes,
        response_types: request.responseTypes,
        resource_prefix: request.resourcePrefix,
      }
    );
    return toAppResponse(res);
  }

  /**
   * Delete an application
   */
  async deleteApp(tenantId: string, clientId: string): Promise<ApiResponse<DeleteIAMAppResponse>> {
    return this.client.delete<DeleteIAMAppResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(tenantId)}/apps/${this.encodePathSegment(clientId)}`)
    );
  }

  /**
   * Rotate application secret
   *
   * Posts to the served route `POST /v1/iam/tenants/{tenant}/apps/{id}/rotate`.
   */
  async rotateAppSecret(tenantId: string, clientId: string): Promise<ApiResponse<RotateIAMAppSecretResponse>> {
    // Rotation is not idempotent: a replayed POST would rotate again and
    // invalidate the secret the first attempt issued, so this request never
    // retries (not even on a network error after the server committed it).
    const res = await this.client.post<RotateIAMAppSecretResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(tenantId)}/apps/${this.encodePathSegment(clientId)}/rotate`),
      {},
      { retry: { enabled: false } }
    );
    if (!res.success) {
      return res;
    }
    // The server answers in snake_case (client_id, client_secret); callers
    // read the camelCase RotateIAMAppSecretResponse fields.
    const raw = (res.data !== null && typeof res.data === 'object' ? res.data : {}) as Record<string, unknown>;
    const str = (camel: string, snake: string): string => {
      const v = raw[camel] ?? raw[snake];
      return typeof v === 'string' ? v : '';
    };
    // A success without a usable secret is not a rotation the caller can use:
    // the old secret may already be invalid. Report it, and never retry.
    const secret = raw.clientSecret ?? raw.client_secret;
    if (typeof secret !== 'string' || secret === '') {
      return errorResponse({
        code: MISSING_ROTATED_SECRET,
        message:
          'the server reported the secret rotation as successful but delivered no replacement secret; ' +
          'the rotation may have completed and invalidated the old secret. Check the application before rotating again',
      });
    }
    return {
      ...res,
      data: {
        clientId: str('clientId', 'client_id'),
        name: str('name', 'name'),
        clientSecret: secret,
        timestamp: str('timestamp', 'timestamp'),
      },
    };
  }
}

/** Wire shape of the server's VerifyTokenResponse (rest/iam/types.go). */
interface VerifyTokenWire {
  valid?: boolean;
  reason?: string;
  subject?: string;
  tenant_id?: string;
  scopes?: string[];
  roles?: string[];
  /** Unix seconds */
  expires_at?: number;
}

/** Wire shape of the server's CheckPermissionResponse (rest/iam/types.go). */
interface CheckPermissionWire {
  allowed?: boolean;
  matched_policy?: string;
  matched_rule?: string;
  evaluation_time_ns?: number;
  matchedPolicy?: string;
  matchedRule?: string;
  evaluationTimeNs?: number;
  reason?: string;
  timestamp?: string;
}
