/**
 * TenantService returns a tenant's isolation class as the SDK's word. The web
 * service writes it as the protojson enum name, under isolationClass.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { TenantService } from '../tenant-service.js';
import type { ApiClient } from '../../client/api-client.js';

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

const CLASSES: Array<[string, string]> = [
  ['TENANT_ISOLATION_CLASS_SHARED_NETWORK', 'shared-network'],
  ['TENANT_ISOLATION_CLASS_DEDICATED_CLUSTER', 'dedicated-cluster'],
];

const NO_CLASS = ['TENANT_ISOLATION_CLASS_UNSPECIFIED', 'TENANT_ISOLATION_CLASS_ORBITAL'];

describe('TenantService isolation class', () => {
  let service: TenantService;
  let mockClient: ApiClient;

  beforeEach(() => {
    mockClient = createMockApiClient();
    service = new TenantService(mockClient);
  });

  it.each(CLASSES)('reads %s as %s in every reply that carries a tenant', async (served, want) => {
    const reply = { success: true, data: { tenant: { id: 't-1', isolationClass: served } } };
    vi.mocked(mockClient.get).mockResolvedValue(reply);
    vi.mocked(mockClient.post).mockResolvedValue(reply);
    vi.mocked(mockClient.put).mockResolvedValue(reply);

    const expected = { id: 't-1', isolationClass: want };
    expect((await service.getTenant('t-1')).data?.tenant).toEqual(expected);
    expect((await service.getTenantByName('acme')).data?.tenant).toEqual(expected);
    expect((await service.createTenant({ name: 'acme' })).data?.tenant).toEqual(expected);
    expect((await service.updateTenant({ tenantId: 't-1' })).data?.tenant).toEqual(expected);
  });

  it.each(NO_CLASS)('leaves the class out for %s', async (served) => {
    vi.mocked(mockClient.get).mockResolvedValue({
      success: true,
      data: { tenant: { id: 't-1', isolationClass: served } },
    });

    const tenant = (await service.getTenant('t-1')).data?.tenant;

    expect(tenant?.id).toBe('t-1');
    expect(tenant).not.toHaveProperty('isolationClass');
  });

  it('reads the class of each listed tenant and keeps the total', async () => {
    vi.mocked(mockClient.get).mockResolvedValue({
      success: true,
      data: {
        tenants: [
          { id: 'a', isolationClass: 'TENANT_ISOLATION_CLASS_SHARED_NETWORK' },
          { id: 'b', isolationClass: 'TENANT_ISOLATION_CLASS_UNSPECIFIED' },
          { id: 'c' },
        ],
        total: 7,
      },
    });

    const data = (await service.listTenants()).data;

    expect(data).toEqual({
      tenants: [{ id: 'a', isolationClass: 'shared-network' }, { id: 'b' }, { id: 'c' }],
      total: 7,
    });
  });

  it('returns a failed reply as it is', async () => {
    const failed = { success: false, error: { code: 'NOT_FOUND', message: 'no such tenant' } };
    vi.mocked(mockClient.get).mockResolvedValue(failed);

    expect(await service.getTenant('t-1')).toBe(failed);
    expect(await service.listTenants()).toBe(failed);
  });
});
