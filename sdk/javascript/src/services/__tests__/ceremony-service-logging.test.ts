/**
 * The SDK's built-in request logger must never write ceremony PINs.
 */

import { describe, it, expect, vi } from 'vitest';
import { ApiClient } from '../../client/api-client.js';
import { createLoggingRequestInterceptor } from '../../client/interceptors.js';
import { CeremonyService } from '../ceremony-service.js';

function clientWithLogger(): { service: CeremonyService; logs: unknown[] } {
  const fetchImpl = vi.fn(
    () =>
      Promise.resolve(
        new Response(JSON.stringify({}), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        })
      )
  );
  const client = new ApiClient({
    baseUrl: 'https://platform.test',
    fetch: fetchImpl as unknown as typeof fetch,
    retry: { maxRetries: 0 },
  });
  const logs: unknown[] = [];
  client.addRequestInterceptor(
    createLoggingRequestInterceptor((message, data) => {
      logs.push(message, data);
    })
  );
  return { service: new CeremonyService(client), logs };
}

describe('CeremonyService request logging', () => {
  it('init does not log the SO or user PIN', async () => {
    const { service, logs } = clientWithLogger();
    await service.init({ soPin: 'so-secret-1234', userPin: 'user-secret-5678' } as never);
    const text = JSON.stringify(logs);
    expect(logs.length).toBeGreaterThan(0);
    expect(text).not.toContain('so-secret-1234');
    expect(text).not.toContain('user-secret-5678');
  });

  it('signCSR does not log the SO PIN', async () => {
    const { service, logs } = clientWithLogger();
    await service.signCSR({ soPin: 'so-secret-9999', csr: 'csr-pem' } as never);
    const text = JSON.stringify(logs);
    expect(logs.length).toBeGreaterThan(0);
    expect(text).not.toContain('so-secret-9999');
  });

  it('still logs the body of a request not marked sensitive', async () => {
    const { service, logs } = clientWithLogger();
    await service.claimCertBegin({ officerId: 'officer-visible' } as never);
    expect(JSON.stringify(logs)).toContain('officer-visible');
  });
});
