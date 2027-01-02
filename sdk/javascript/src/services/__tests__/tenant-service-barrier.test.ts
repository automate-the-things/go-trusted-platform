/**
 * The passphrase of TenantService.initBarrier over a real ApiClient: the body
 * is the protojson form of InitTenantBarrierRequest
 * (pkg/api/grpc/proto/tenant.proto), whose passphrase is a bytes field.
 */

import { describe, it, expect, vi } from 'vitest';
import { ApiClient } from '../../client/api-client.js';
import { createLoggingRequestInterceptor, createLoggingResponseInterceptor } from '../../client/interceptors.js';
import { TenantService } from '../tenant-service.js';

function tenantsOverFetch() {
  const fetch = vi.fn((_url: string, _init?: RequestInit) =>
    Promise.resolve(
      new Response(JSON.stringify({ status: { success: true, message: 'ok' } }), {
        status: 201,
        headers: { 'Content-Type': 'application/json' },
      })
    )
  );
  const client = new ApiClient({ baseUrl: 'https://api.example.com', fetch: fetch as unknown as typeof globalThis.fetch });
  const sentBody = (): unknown => JSON.parse(fetch.mock.calls[0]?.[1]?.body as string);
  return { client, fetch, sentBody, tenants: new TenantService(client) };
}

describe('TenantService barrier', () => {
  it.each([
    ['ASCII text', 'correct horse', 'Y29ycmVjdCBob3JzZQ=='],
    ['text outside Latin-1, as UTF-8', 'pässwört €', 'cMOkc3N3w7ZydCDigqw='],
    ['surrounding spaces, kept', ' a ', 'IGEg'],
  ])('initBarrier posts the passphrase as base64: %s', async (_name, passphrase, wire) => {
    const { fetch, sentBody, tenants } = tenantsOverFetch();

    const result = await tenants.initBarrier('t1', { passphrase });

    expect(fetch).toHaveBeenCalledTimes(1);
    expect(fetch.mock.calls[0]?.[0]).toContain('/v1/tenants/t1/barrier/init');
    expect(sentBody()).toEqual({ passphrase: wire, threshold: 0, shares: 0 });
    expect(result.data?.status.success).toBe(true);
  });

  it('initBarrier without a passphrase sends nothing', async () => {
    const { sentBody, tenants } = tenantsOverFetch();

    await tenants.initBarrier('t1');

    expect(sentBody()).not.toHaveProperty('passphrase');
  });

  it('initBarrier sends the passphrase and the request logger redacts it', async () => {
    const { client, sentBody, tenants } = tenantsOverFetch();
    const logger = vi.fn();
    client.interceptors.request.add(createLoggingRequestInterceptor(logger));
    client.interceptors.response.add(createLoggingResponseInterceptor(logger));

    await tenants.initBarrier('t1', { passphrase: 'correct horse' });

    expect(sentBody()).toMatchObject({ passphrase: 'Y29ycmVjdCBob3JzZQ==' });
    expect(logger).toHaveBeenCalledTimes(2);
    expect(logger.mock.calls[0]?.[1]).toMatchObject({ body: '[REDACTED]' });
    expect(JSON.stringify(logger.mock.calls)).not.toContain('Y29ycmVjdCBob3JzZQ==');
  });
});
