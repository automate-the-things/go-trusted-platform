/**
 * The manifest list query must use the names the server reads
 * (pkg/webservice/v1/rest/attestation/server_router.go, listManifests:
 * limit, offset, host_id, start_time, end_time). The server ignores any other
 * name and answers with the first page of every host's manifests.
 */

import { describe, it, expect, vi } from 'vitest';
import { AttestationService } from '../attestation-service.js';
import type { ApiClient } from '../../client/api-client.js';
import type { ListManifestsRequest } from '../../types/attestation.js';

async function requestedUrl(request?: ListManifestsRequest): Promise<URL> {
  const get = vi.fn().mockResolvedValue({ success: true, data: { manifests: [] } });
  await new AttestationService({ get } as unknown as ApiClient).listManifests(request);
  expect(get).toHaveBeenCalledTimes(1);
  return new URL(String(get.mock.calls[0]?.[0]), 'https://api.example.com');
}

describe('AttestationService.listManifests query', () => {
  it('sends every filter under the name the server reads', async () => {
    const url = await requestedUrl({
      hostId: 'host-1',
      startTime: '2026-12-01T00:00:00Z',
      endTime: '2026-12-02T00:00:00Z',
      limit: 20,
      offset: 40,
    });

    expect(url.pathname).toBe('/v1/attestation/manifests');
    expect(Object.fromEntries(url.searchParams)).toEqual({
      host_id: 'host-1',
      start_time: '2026-12-01T00:00:00Z',
      end_time: '2026-12-02T00:00:00Z',
      limit: '20',
      offset: '40',
    });
  });

  it('sends the offset as given when it is not a multiple of the limit', async () => {
    const url = await requestedUrl({ limit: 10, offset: 15 });
    expect(Object.fromEntries(url.searchParams)).toEqual({ limit: '10', offset: '15' });
  });

  it('sends no query without a request', async () => {
    expect((await requestedUrl()).search).toBe('');
  });
});
