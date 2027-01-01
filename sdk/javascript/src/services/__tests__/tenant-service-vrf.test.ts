/**
 * TenantService returns a tenant's VRF from every reply that carries a tenant:
 * the web service's wrapped tenant and the daemon's bare one. A tenant without
 * a VRF has no vrf field.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { TenantService } from '../tenant-service.js';
import type { ApiClient } from '../../client/api-client.js';
import type { TenantVrf } from '../../types/tenant.js';

function createMockApiClient(): ApiClient {
  return {
    get: vi.fn(),
    post: vi.fn(),
    put: vi.fn(),
    patch: vi.fn(),
    delete: vi.fn(),
    head: vi.fn(),
    options: vi.fn(),
    fetch: vi.fn(),
    baseUrl: 'https://api.example.com',
  } as unknown as ApiClient;
}

const VRF: TenantVrf = { name: 'tenant-50001', l3vni: 50001 };

const REPLIES: Array<[string, object, object]> = [
  [
    'the web service',
    { tenant: { id: 't-1', displayName: 'Acme', vrf: VRF } },
    { tenant: { id: 't-1', displayName: 'Acme' } },
  ],
  [
    'the daemon',
    { id: 't-1', display_name: 'Acme', vrf: VRF },
    { id: 't-1', display_name: 'Acme' },
  ],
];

describe('TenantService VRF', () => {
  let service: TenantService;
  let mockClient: ApiClient;

  beforeEach(() => {
    mockClient = createMockApiClient();
    service = new TenantService(mockClient);
  });

  /** Answers every request with data and returns the tenant of each reply. */
  async function everyTenant(data: object): Promise<unknown[]> {
    const reply = { success: true, data };
    vi.mocked(mockClient.get).mockResolvedValue(reply);
    vi.mocked(mockClient.post).mockResolvedValue(reply);
    vi.mocked(mockClient.put).mockResolvedValue(reply);

    return [
      (await service.getTenant('t-1')).data?.tenant,
      (await service.getTenantByName('acme')).data?.tenant,
      (await service.createTenant({ name: 'acme' })).data?.tenant,
      (await service.updateTenant({ tenantId: 't-1' })).data?.tenant,
    ];
  }

  it.each(REPLIES)('reads the VRF in every reply of %s', async (_server, withVrf) => {
    for (const tenant of await everyTenant(withVrf)) {
      expect(tenant).toEqual({ id: 't-1', displayName: 'Acme', vrf: VRF });
    }
  });

  it.each(REPLIES)('has no vrf field when %s sends none', async (_server, _withVrf, without) => {
    for (const tenant of await everyTenant(without)) {
      expect(tenant).toEqual({ id: 't-1', displayName: 'Acme' });
      expect(tenant).not.toHaveProperty('vrf');
    }
  });

  it('reads the VRF of each listed tenant', async () => {
    vi.mocked(mockClient.get).mockResolvedValue({
      success: true,
      data: { tenants: [{ id: 'a', vrf: VRF }, { id: 'b' }], total: 2 },
    });

    const tenants = (await service.listTenants()).data?.tenants;

    expect(tenants?.[0]?.vrf).toEqual(VRF);
    expect(tenants?.[1]).not.toHaveProperty('vrf');
  });
});
