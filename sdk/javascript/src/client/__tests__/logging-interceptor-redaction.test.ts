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

  const pairs: [string, string][] = [
    ['authorization', 'Bearer s3cret'],
    ['Cookie', 'session=s3cret'],
    ['PROXY-AUTHORIZATION', 'Basic s3cret'],
    ['X-API-Key', 's3cret'],
    ['X-Auth-Token', 's3cret'],
    ['Accept', 'application/json'],
  ];

  const forms: [string, () => unknown][] = [
    ['a plain object', () => Object.fromEntries(pairs)],
    ['a Headers', () => new Headers(pairs)],
    ['a list of pairs', () => pairs.map(([name, value]) => [name, value])],
  ];

  it.each(forms)('replaces the credentials of headers given as %s', async (_form, build) => {
    const logger = vi.fn();
    const headers = build() as Record<string, string>;
    const config: RequestInit = { headers };

    const result = await createLoggingRequestInterceptor(logger)(config, {
      url: 'https://api.example.com/v1/x',
      method: 'GET',
      headers,
      attempt: 0,
      metadata: {},
    });

    const { headers: logged } = logger.mock.calls[0]?.[1] as { headers: [string, string][] | Record<string, string> };
    const entries = Array.isArray(logged) ? logged : Object.entries(logged);
    expect(Object.fromEntries(entries.map(([name, value]) => [name.toLowerCase(), value]))).toEqual({
      authorization: '[REDACTED]',
      cookie: '[REDACTED]',
      'proxy-authorization': '[REDACTED]',
      'x-api-key': '[REDACTED]',
      'x-auth-token': '[REDACTED]',
      accept: 'application/json',
    });
    expect(result).toBe(config);
    expect(headers).toEqual(build());
  });
});
