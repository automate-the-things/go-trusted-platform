/**
 * IAMService.rotateAppSecret wire test (#2054).
 *
 * The server rotates an application secret at
 * POST /api/v1/iam/tenants/{tenant}/apps/{id}/rotate
 * (pkg/webservice/v1/rest/iam/router.go). The SDK must post to that
 * route, not the unserved /rotate-secret path.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { IAMService, MISSING_ROTATED_SECRET } from '../iam-service.js';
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

describe('IAMService.rotateAppSecret', () => {
  let mockClient: ApiClient;
  let service: IAMService;

  beforeEach(() => {
    mockClient = createMockApiClient();
    vi.mocked(mockClient.post).mockResolvedValue({ success: true, data: {} });
    service = new IAMService(mockClient);
  });

  it('POSTs /v1/iam/tenants/{tenant}/apps/{id}/rotate', async () => {
    await service.rotateAppSecret('t1', 'c1');
    expect(mockClient.post).toHaveBeenCalledTimes(1);
    expect(mockClient.post).toHaveBeenCalledWith('/v1/iam/tenants/t1/apps/c1/rotate', {}, { retry: { enabled: false } });
  });

  it('encodes the tenant path segment', async () => {
    await service.rotateAppSecret('t/1', 'c1');
    expect(mockClient.post).toHaveBeenCalledTimes(1);
    expect(mockClient.post).toHaveBeenCalledWith('/v1/iam/tenants/t%2F1/apps/c1/rotate', {}, { retry: { enabled: false } });
  });

  it('never retries the rotation POST, so one call cannot rotate twice', async () => {
    await service.rotateAppSecret('t1', 'c1');
    const opts = vi.mocked(mockClient.post).mock.calls[0]?.[2];
    expect(opts).toEqual({ retry: { enabled: false } });
  });

  it("normalizes the server's snake_case reply to clientId and clientSecret", async () => {
    vi.mocked(mockClient.post).mockResolvedValue({
      success: true,
      data: { client_id: 'c1', name: 'app', client_secret: 's3cr3t', timestamp: 'now' },
    });
    const res = await service.rotateAppSecret('t1', 'c1');
    expect(res.success).toBe(true);
    expect(res.data).toEqual({ clientId: 'c1', name: 'app', clientSecret: 's3cr3t', timestamp: 'now' });
  });

  it('answers a success without a usable client_secret with an error, never an empty secret', async () => {
    for (const data of [
      { client_id: 'c1', name: 'app' },
      { client_id: 'c1', client_secret: '' },
      { client_id: 'c1', client_secret: 42 },
      { client_id: 'c1', client_secret: null },
      null,
    ]) {
      vi.mocked(mockClient.post).mockClear();
      vi.mocked(mockClient.post).mockResolvedValue({ success: true, data });
      const res = await service.rotateAppSecret('t1', 'c1');
      expect(res.success).toBe(false);
      expect(res.data).toBeUndefined();
      expect(res.error?.code).toBe(MISSING_ROTATED_SECRET);
      expect(res.error?.message).toMatch(/may have (been )?rotated|may have completed/i);
      // Still one POST: the SDK never retries a rotation.
      expect(mockClient.post).toHaveBeenCalledTimes(1);
    }
  });

  it('passes a failed reply through unchanged', async () => {
    const failed = { success: false, error: { code: 'X', message: 'no' } };
    vi.mocked(mockClient.post).mockResolvedValue(failed);
    expect(await service.rotateAppSecret('t1', 'c1')).toBe(failed);
  });
});
