/**
 * The ceremony one-shot writes (Init, ClaimCertComplete, ClaimShareComplete,
 * SignCSR) must never be retried: a lost response after the server commits
 * would discard the only copy of the result and report the retry's refusal.
 */
import { describe, it, expect, vi } from 'vitest';
import { ApiClient } from '../../client/api-client.js';
import {
  CeremonyService,
  type CeremonyClaimCertBeginRequest,
  type CeremonyClaimCertCompleteRequest,
  type CeremonyClaimShareCompleteRequest,
  type CeremonyInitRequest,
  type CeremonySignCSRRequest,
} from '../ceremony-service.js';

function failingService(): { service: CeremonyService; fetchImpl: ReturnType<typeof vi.fn> } {
  const fetchImpl = vi.fn(() => Promise.reject(new TypeError('network down')));
  const client = new ApiClient({
    baseUrl: 'https://platform.test',
    fetch: fetchImpl as unknown as typeof fetch,
    retry: { maxRetries: 2, initialDelayMs: 1, maxDelayMs: 1, retryOnNetworkError: true },
  });
  return { service: new CeremonyService(client), fetchImpl };
}

function postCount(fetchImpl: ReturnType<typeof vi.fn>): number {
  return fetchImpl.mock.calls.filter((call) => {
    const init = call[1] as RequestInit | undefined;
    const method = init?.method ?? (call[0] instanceof Request ? call[0].method : 'GET');
    return method.toUpperCase() === 'POST';
  }).length;
}

describe('CeremonyService one-shot writes are not retried', () => {
  const oneShots: Array<[string, (s: CeremonyService) => Promise<unknown>]> = [
    ['init', (s) => s.init({} as CeremonyInitRequest)],
    ['claimCertComplete', (s) => s.claimCertComplete({} as CeremonyClaimCertCompleteRequest)],
    ['claimShareComplete', (s) => s.claimShareComplete({} as CeremonyClaimShareCompleteRequest)],
    ['signCSR', (s) => s.signCSR({} as CeremonySignCSRRequest)],
  ];

  it.each(oneShots)('%s sends exactly one POST when the fetch fails', async (_name, call) => {
    const { service, fetchImpl } = failingService();
    await call(service).catch(() => undefined);
    expect(postCount(fetchImpl)).toBe(1);
  });

  it('a retryable write (claimCertBegin) still retries, so the client under test retries', async () => {
    const { service, fetchImpl } = failingService();
    await service.claimCertBegin({} as CeremonyClaimCertBeginRequest).catch(() => undefined);
    expect(postCount(fetchImpl)).toBe(3);
  });
});
