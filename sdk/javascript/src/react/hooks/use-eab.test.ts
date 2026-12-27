/**
 * useEAB routes each of its mutations to the matching EABService method.
 *
 * useMutation is replaced by a stub that hands back the mutation function,
 * so the hook runs as a plain call and each mutation can be invoked
 * directly.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';

type Fn = (...args: unknown[]) => unknown;

const service = vi.hoisted(() => ({
  create: vi.fn(),
  revoke: vi.fn(),
  validate: vi.fn(),
  delete: vi.fn(),
  getQRCode: vi.fn(),
  getEnrollmentURL: vi.fn(),
  markUsed: vi.fn(),
  cleanupExpired: vi.fn(),
}));

vi.mock('../context.js', () => ({ usePlatformClient: () => ({ eab: service }) }));
vi.mock('./use-mutation.js', () => ({ useMutation: (fn: Fn) => ({ fn }) }));
vi.mock('./use-api.js', () => ({ useApi: vi.fn() }));

import { useEAB } from './use-eab.js';

const fnOf = (mutation: unknown): Fn => (mutation as { fn: Fn }).fn;

describe('useEAB', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('routes the existing mutations to the service', async () => {
    const ok = { success: true, data: {} };
    for (const m of Object.values(service)) {
      m.mockResolvedValue(ok);
    }
    const result = useEAB();

    await fnOf(result.revoke)(3);
    await fnOf(result.deleteCredential)(4);
    await fnOf(result.getQRCode)({ id: 5, size: 128 });
    await fnOf(result.getEnrollmentURL)(6);

    expect(service.revoke).toHaveBeenCalledWith(3);
    expect(service.delete).toHaveBeenCalledWith(4);
    expect(service.getQRCode).toHaveBeenCalledWith(5, 128);
    expect(service.getEnrollmentURL).toHaveBeenCalledWith(6);
  });

  it('marks a credential used through service.markUsed', async () => {
    const used = { success: true, data: { success: true } };
    service.markUsed.mockResolvedValue(used);
    const result = useEAB();

    await expect(fnOf(result.markUsed)(9)).resolves.toBe(used);
    expect(service.markUsed).toHaveBeenCalledWith(9);
  });

  it('cleans up expired credentials through service.cleanupExpired', async () => {
    const cleaned = { success: true, data: { deletedCount: 2 } };
    service.cleanupExpired.mockResolvedValue(cleaned);
    const result = useEAB();

    await expect(fnOf(result.cleanupExpired)({ tenantId: 't-1' })).resolves.toBe(cleaned);
    expect(service.cleanupExpired).toHaveBeenCalledWith({ tenantId: 't-1' });

    await fnOf(result.cleanupExpired)(undefined);
    expect(service.cleanupExpired).toHaveBeenLastCalledWith(undefined);
  });
});
