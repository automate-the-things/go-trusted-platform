/**
 * TenantService returns a tenant's isolation class as the SDK's word. The web
 * service writes it as the protojson enum name, under isolationClass, in a
 * wrapped tenant; the daemon writes the word, under isolation_class, in a bare
 * tenant with snake_case names.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { TenantService } from '../tenant-service.js';
import type { ApiClient } from '../../client/api-client.js';
import type { TenantIsolationClass } from '../../types/tenant.js';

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

/** What a server that reads the class answers to the question about it. */
const READS_CLASS = {
  success: false,
  error: { code: 'HTTP_400', message: 'invalid tenant isolation class: "-1"', status: 400 },
};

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

  it.each([...CLASSES, ['orbital', 'orbital']])(
    'asks for %s with the word %s at creation',
    async (sent, word) => {
      vi.mocked(mockClient.post).mockResolvedValue(READS_CLASS);

      await service.createTenant({ name: 'acme', isolationClass: word as TenantIsolationClass });

      expect(vi.mocked(mockClient.post).mock.calls.map((call) => call[1])).toEqual([
        { name: '', isolation_class: '-1' },
        { name: 'acme', isolation_class: sent },
      ]);
    }
  );

  it('sends no class to a server that does not read it', async () => {
    vi.mocked(mockClient.post).mockResolvedValue({
      success: false,
      error: { code: 'HTTP_400', message: 'name is required', status: 400 },
    });

    const reply = await service.createTenant({ name: 'acme', isolationClass: 'dedicated-cluster' });

    expect(reply.success).toBe(false);
    expect(reply.error?.message).toContain('does not support tenant isolation classes');
    expect(mockClient.post).toHaveBeenCalledTimes(1);
  });

  it('returns the failure of the question when it is not about the class', async () => {
    const error = { code: 'HTTP_403', message: 'forbidden', status: 403 };
    vi.mocked(mockClient.post).mockResolvedValue({ success: false, error });

    const reply = await service.createTenant({ name: 'acme', isolationClass: 'shared-network' });

    expect(reply).toEqual({ success: false, error });
    expect(mockClient.post).toHaveBeenCalledTimes(1);
  });

  it('asks for no class when the creation names none', async () => {
    vi.mocked(mockClient.post).mockResolvedValue({ success: false });

    await service.createTenant({ name: 'acme' });

    expect(vi.mocked(mockClient.post).mock.calls.map((call) => call[1])).toEqual([
      { name: 'acme' },
    ]);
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

  it.each(['shared-network', 'dedicated-cluster'])(
    'reads %s in every bare daemon reply',
    async (word) => {
      const reply = {
        success: true,
        data: {
          id: 't-1',
          name: 'acme',
          display_name: 'Acme',
          compute_quota: { max_vms: 5, max_memory_mb: 1024 },
          labels: { cost_center: 'a_b' },
          created_at: '2026-12-24T00:00:00Z',
          isolation_class: word,
        },
      };
      vi.mocked(mockClient.get).mockResolvedValue(reply);
      vi.mocked(mockClient.post).mockResolvedValue(reply);
      vi.mocked(mockClient.put).mockResolvedValue(reply);

      const expected = {
        tenant: {
          id: 't-1',
          name: 'acme',
          displayName: 'Acme',
          computeQuota: { maxVms: 5, maxMemoryMb: 1024 },
          labels: { cost_center: 'a_b' },
          createdAt: '2026-12-24T00:00:00Z',
          isolationClass: word,
        },
      };
      expect((await service.getTenant('t-1')).data).toEqual(expected);
      expect((await service.getTenantByName('acme')).data).toEqual(expected);
      expect((await service.createTenant({ name: 'acme' })).data).toEqual(expected);
      expect((await service.updateTenant({ tenantId: 't-1' })).data).toEqual(expected);
    }
  );

  it('reads the class of each tenant of a daemon list', async () => {
    vi.mocked(mockClient.get).mockResolvedValue({
      success: true,
      data: {
        tenants: [
          { id: 'a', display_name: 'A', isolation_class: 'shared-network' },
          { id: 'b', isolation_class: 'dedicated-cluster' },
          { id: 'c', isolation_class: 'orbital' },
          { id: 'd' },
        ],
        total: 4,
        limit: 100,
        offset: 0,
      },
    });

    const data = (await service.listTenants()).data;

    expect(data?.total).toBe(4);
    expect(data?.tenants).toEqual([
      { id: 'a', displayName: 'A', isolationClass: 'shared-network' },
      { id: 'b', isolationClass: 'dedicated-cluster' },
      { id: 'c' },
      { id: 'd' },
    ]);
  });

  it('returns a reply that carries no tenant as it is', async () => {
    const reply = { success: true, data: { status: { success: false, message: 'refused' } } };
    vi.mocked(mockClient.post).mockResolvedValue(reply);

    expect(await service.createTenant({ name: 'acme' })).toBe(reply);
  });

  it('returns a failed reply as it is', async () => {
    const failed = { success: false, error: { code: 'NOT_FOUND', message: 'no such tenant' } };
    vi.mocked(mockClient.get).mockResolvedValue(failed);

    expect(await service.getTenant('t-1')).toBe(failed);
    expect(await service.listTenants()).toBe(failed);
  });
});
