/**
 * The built-in request logger over a real ApiClient: the tenant unseal key
 * reaches the server and never the log.
 */

import { describe, it, expect, vi } from 'vitest';
import { ApiClient } from '../api-client.js';
import { createLoggingRequestInterceptor, createLoggingResponseInterceptor } from '../interceptors.js';
import { TenantService } from '../../services/tenant-service.js';

const KEY = 'AAECAwQFBgc=';

function loggedClient() {
  const fetch = vi.fn((_url: string, _init?: RequestInit) =>
    Promise.resolve(
      new Response(JSON.stringify({ status: { success: true, message: 'ok' } }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })
    )
  );
  const client = new ApiClient({ baseUrl: 'https://api.example.com', fetch: fetch as unknown as typeof globalThis.fetch });
  const logger = vi.fn();
  client.interceptors.request.add(createLoggingRequestInterceptor(logger));
  client.interceptors.response.add(createLoggingResponseInterceptor(logger));
  return { fetch, logger, tenants: new TenantService(client) };
}

describe('createLoggingRequestInterceptor', () => {
  it('sends the unseal key and logs it as redacted', async () => {
    const { fetch, logger, tenants } = loggedClient();

    await tenants.unsealBarrier('t1', { key: KEY });

    expect(JSON.parse(fetch.mock.calls[0]?.[1]?.body as string)).toEqual({ key: KEY });
    expect(logger).toHaveBeenCalledTimes(2);
    expect(JSON.stringify(logger.mock.calls)).not.toContain(KEY);
    expect(logger.mock.calls[0]?.[1]).toMatchObject({ body: '[REDACTED]' });
  });

  it('logs the body of any other request', async () => {
    const { logger, tenants } = loggedClient();

    await tenants.checkQuota({ tenantId: 't1', resource: 'vms', amount: 5 });

    expect(logger.mock.calls[0]?.[1]).toMatchObject({ body: { resource: 'vms', amount: 5 } });
  });
});
