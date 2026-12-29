/**
 * VTPMService.importBundle against POST /api/v1/vtpm/bundles/import
 * (pkg/webservice/v1/rest/vtpm/handlers.go ImportBundle): the handler reads
 * the raw tar.gz request body, so the archive is the whole body, never
 * multipart or JSON.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { VTPMService } from '../vtpm-service.js';
import type { ApiClient } from '../../client/api-client.js';
import { ApiError } from '../../errors/api-error.js';
import type { VTPMBundle } from '../../types/vtpm.js';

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

const bundle = { id: 'vm-1', name: 'vm-1' } as unknown as VTPMBundle;

describe('VTPMService.importBundle', () => {
  let service: VTPMService;
  let mockClient: ApiClient;
  const archive = new Blob([new Uint8Array([0x1f, 0x8b, 0x08, 0x00])], { type: 'application/gzip' });

  beforeEach(() => {
    mockClient = createMockApiClient();
    service = new VTPMService(mockClient);
    vi.mocked(mockClient.post).mockResolvedValue({ success: true, data: { bundle } });
    vi.mocked(mockClient.get).mockResolvedValue({ success: true, data: { bundle } });
  });

  it('posts the archive to /bundles/import as the raw body', async () => {
    await service.importBundle(archive);
    expect(mockClient.post).toHaveBeenCalledTimes(1);
    const call = vi.mocked(mockClient.post).mock.calls[0];
    expect(call?.[0]).toBe('/v1/vtpm/bundles/import');
    expect(call?.[1]).toBe(archive);
  });

  it('sends Content-Type application/gzip', async () => {
    await service.importBundle(archive);
    const options = vi.mocked(mockClient.post).mock.calls[0]?.[2];
    expect(options?.headers?.['Content-Type']).toBe('application/gzip');
  });

  it('decodes the returned bundle like getBundle', async () => {
    const imported = await service.importBundle(archive);
    const got = await service.getBundle('vm-1');
    expect(imported).toEqual(got.data);
    expect(imported.bundle.id).toBe('vm-1');
  });

  it("rejects with the server's message and status on a refusal", async () => {
    vi.mocked(mockClient.post).mockResolvedValue({
      success: false,
      error: { code: 'CONFLICT', message: 'vtpm: bundle already exists', status: 409 },
    });
    const refused = service.importBundle(archive);
    await expect(refused).rejects.toBeInstanceOf(ApiError);
    await expect(refused).rejects.toMatchObject({
      message: 'vtpm: bundle already exists',
      code: 'CONFLICT',
      status: 409,
    });
  });
});
