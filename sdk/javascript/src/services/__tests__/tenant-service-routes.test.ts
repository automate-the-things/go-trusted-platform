/**
 * Route tests for TenantService: the quota check, the DEK status read and the
 * three barrier calls each send the method, path and body the webservice
 * serves (pkg/webservice/v1/rest/tenant/router.go).
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { TenantService } from '../tenant-service.js';
import { UnsafeIntegerError } from '../../errors/index.js';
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

const okStatus = { status: { success: true, message: 'ok' } };

describe('TenantService routes', () => {
  let service: TenantService;
  let mockClient: ApiClient;

  beforeEach(() => {
    mockClient = createMockApiClient();
    service = new TenantService(mockClient);
  });

  it('checkQuota posts to /v1/tenants/{id}/quota-check', async () => {
    // protojson writes int64 as a decimal string.
    const answer = {
      success: true,
      data: { tenantId: 't1', resource: 'vms', amount: '5', available: true, message: '' },
    };
    vi.mocked(mockClient.post).mockResolvedValue(answer);

    const result = await service.checkQuota({ tenantId: 't1', resource: 'vms', amount: 5 });

    expect(mockClient.post).toHaveBeenCalledTimes(1);
    expect(vi.mocked(mockClient.post).mock.calls[0]?.[0]).toBe('/v1/tenants/t1/quota-check');
    expect(vi.mocked(mockClient.post).mock.calls[0]?.[1]).toEqual({ resource: 'vms', amount: 5 });
    expect(result).toEqual({
      success: true,
      data: { tenantId: 't1', resource: 'vms', amount: 5, available: true, message: '' },
    });
  });

  it('checkQuota throws on an amount no number holds exactly', async () => {
    vi.mocked(mockClient.post).mockResolvedValue({ success: true, data: { amount: '9007199254740993' } });

    await expect(service.checkQuota({ tenantId: 't1', resource: 'vms', amount: 1 })).rejects.toThrow(
      new UnsafeIntegerError('amount', '9007199254740993')
    );
  });

  it('getDEKStatus reads /v1/tenants/{id}/dek', async () => {
    // protojson writes uint64 as a decimal string, int32 and double as numbers.
    const plain = { tenantId: 't1', status: 'active', warningPercent: 80, usagePercent: 12.5, needsRotation: false };
    const counters = { version: '3', usageCount: '42', bytesUsed: '0', maxUsageCount: '4294967296' };
    vi.mocked(mockClient.get).mockResolvedValue({
      success: true,
      data: { dekStatus: { ...plain, ...counters, maxBytesUsed: '9007199254740991' } },
    });

    const result = await service.getDEKStatus('t1');

    expect(mockClient.get).toHaveBeenCalledTimes(1);
    expect(vi.mocked(mockClient.get).mock.calls[0]?.[0]).toBe('/v1/tenants/t1/dek');
    expect(result.data?.dekStatus).toEqual({
      ...plain,
      version: 3,
      usageCount: 42,
      bytesUsed: 0,
      maxUsageCount: 4294967296,
      maxBytesUsed: Number.MAX_SAFE_INTEGER,
    });
  });

  it('getDEKStatus throws on a limit no number holds exactly', async () => {
    vi.mocked(mockClient.get).mockResolvedValue({
      success: true,
      data: { dekStatus: { version: '1', maxBytesUsed: '18446744073709551615' } },
    });

    await expect(service.getDEKStatus('t1')).rejects.toThrow(
      new UnsafeIntegerError('maxBytesUsed', '18446744073709551615')
    );
  });

  it('initBarrier posts zero threshold and shares to /v1/tenants/{id}/barrier/init', async () => {
    const answer = { success: true, data: okStatus };
    vi.mocked(mockClient.post).mockResolvedValue(answer);

    const result = await service.initBarrier('t1');

    expect(mockClient.post).toHaveBeenCalledTimes(1);
    expect(vi.mocked(mockClient.post).mock.calls[0]?.[0]).toBe('/v1/tenants/t1/barrier/init');
    expect(vi.mocked(mockClient.post).mock.calls[0]?.[1]).toEqual({ threshold: 0, shares: 0 });
    expect(result.data?.status.success).toBe(true);
  });

  // TenantGRPCServer.InitTenantBarrier refuses key shares with InvalidArgument.
  it.each([{ threshold: 2 }, { shares: 3 }, { threshold: 2, shares: 3 }])(
    'initBarrier sends %j as given and returns the refusal',
    async (request) => {
      const refusal = {
        success: false,
        error: { code: 'INVALID_ARGUMENT', message: 'tenant barrier does not support shamir shares', status: 400 },
      };
      vi.mocked(mockClient.post).mockResolvedValue(refusal);

      expect(await service.initBarrier('t1', request)).toBe(refusal);
      expect(vi.mocked(mockClient.post).mock.calls[0]?.[1]).toEqual({ threshold: 0, shares: 0, ...request });
    }
  );

  it('unsealBarrier posts the base64 key to /v1/tenants/{id}/barrier/unseal', async () => {
    const answer = { success: true, data: okStatus };
    vi.mocked(mockClient.post).mockResolvedValue(answer);
    const log = vi.spyOn(console, 'log');
    const debug = vi.spyOn(console, 'debug');

    const result = await service.unsealBarrier('t1', { key: 'c2VjcmV0LWtleQ==' });

    expect(mockClient.post).toHaveBeenCalledTimes(1);
    expect(vi.mocked(mockClient.post).mock.calls[0]?.[0]).toBe('/v1/tenants/t1/barrier/unseal');
    expect(vi.mocked(mockClient.post).mock.calls[0]?.[1]).toEqual({ key: 'c2VjcmV0LWtleQ==' });
    expect(result.data?.status.success).toBe(true);
    expect(log).not.toHaveBeenCalled();
    expect(debug).not.toHaveBeenCalled();
    log.mockRestore();
    debug.mockRestore();
  });

  it('sealBarrier posts with no body to /v1/tenants/{id}/barrier/seal', async () => {
    const answer = { success: true, data: okStatus };
    vi.mocked(mockClient.post).mockResolvedValue(answer);

    const result = await service.sealBarrier('t1');

    expect(mockClient.post).toHaveBeenCalledTimes(1);
    expect(vi.mocked(mockClient.post).mock.calls[0]?.[0]).toBe('/v1/tenants/t1/barrier/seal');
    expect(vi.mocked(mockClient.post).mock.calls[0]?.[1]).toBeUndefined();
    expect(result.data?.status.success).toBe(true);
  });

  it('escapes an id with a slash in every changed path', async () => {
    vi.mocked(mockClient.post).mockResolvedValue({ success: true, data: okStatus });
    vi.mocked(mockClient.get).mockResolvedValue({ success: true, data: {} });

    await service.checkQuota({ tenantId: 'a/b', resource: 'vms', amount: 1 });
    await service.getDEKStatus('a/b');
    await service.initBarrier('a/b');
    await service.unsealBarrier('a/b', { key: 'AA==' });
    await service.sealBarrier('a/b');

    const posts = vi.mocked(mockClient.post).mock.calls.map((c) => c[0]);
    expect(posts).toEqual([
      '/v1/tenants/a%2Fb/quota-check',
      '/v1/tenants/a%2Fb/barrier/init',
      '/v1/tenants/a%2Fb/barrier/unseal',
      '/v1/tenants/a%2Fb/barrier/seal',
    ]);
    expect(vi.mocked(mockClient.get).mock.calls[0]?.[0]).toBe('/v1/tenants/a%2Fb/dek');
  });

  it('passes a refusal from a daemon with no barrier to the caller', async () => {
    const refusal = {
      success: false,
      error: { code: 'FAILED_PRECONDITION', message: 'tenant barrier not configured' },
    };
    vi.mocked(mockClient.post).mockResolvedValue(refusal);

    expect(await service.initBarrier('t1')).toBe(refusal);
    expect(await service.unsealBarrier('t1', { key: 'AA==' })).toBe(refusal);
    expect(await service.sealBarrier('t1')).toBe(refusal);
  });

  it('passes a rejected request to the caller', async () => {
    vi.mocked(mockClient.post).mockRejectedValue(new Error('503 Service Unavailable'));

    await expect(service.sealBarrier('t1')).rejects.toThrow('503 Service Unavailable');
  });
});
