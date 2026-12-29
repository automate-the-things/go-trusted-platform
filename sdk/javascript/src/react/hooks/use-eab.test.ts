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
  get: vi.fn(),
  getByKeyId: vi.fn(),
  list: vi.fn(),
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

import { useApi } from './use-api.js';
import { useEAB, useEABList } from './use-eab.js';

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

    await fnOf(result.revoke)('9007199254740993');
    await fnOf(result.deleteCredential)('9007199254740994');
    await fnOf(result.getQRCode)({ id: '9007199254740995', size: 128 });
    await fnOf(result.getEnrollmentURL)('9007199254740996');

    expect(service.revoke).toHaveBeenCalledWith('9007199254740993');
    expect(service.delete).toHaveBeenCalledWith('9007199254740994');
    expect(service.getQRCode).toHaveBeenCalledWith('9007199254740995', 128);
    expect(service.getEnrollmentURL).toHaveBeenCalledWith('9007199254740996');
  });

  it('marks a credential used through service.markUsed', async () => {
    const used = { success: true, data: { success: true } };
    service.markUsed.mockResolvedValue(used);
    const result = useEAB();

    await expect(fnOf(result.markUsed)('9007199254740999')).resolves.toBe(used);
    expect(service.markUsed).toHaveBeenCalledWith('9007199254740999');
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

  it('gets a credential by id through service.get', async () => {
    const got = { success: true, data: { credential: { id: '9007199254740997' } } };
    service.get.mockResolvedValue(got);
    const result = useEAB();

    await expect(fnOf(result.get)('9007199254740997')).resolves.toBe(got);
    expect(service.get).toHaveBeenCalledWith('9007199254740997');
  });

  it('gets a credential by key id through service.getByKeyId', async () => {
    const got = { success: true, data: { credential: { keyId: 'kid-1' } } };
    service.getByKeyId.mockResolvedValue(got);
    const result = useEAB();

    await expect(fnOf(result.getByKeyId)('kid-1')).resolves.toBe(got);
    expect(service.getByKeyId).toHaveBeenCalledWith('kid-1');
  });
});

describe('useEABList', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('lists through service.list with the filters as dependencies', async () => {
    const listed = { success: true, data: { credentials: [] } };
    service.list.mockResolvedValue(listed);
    const filters = { page: 2, pageSize: 10, status: 'ACTIVE' as const, tenantId: 't-1', profileId: 'p-1' };

    useEABList({ filters, enabled: false, refetchInterval: 500 });

    expect(useApi).toHaveBeenCalledTimes(1);
    const [fetcher, deps, opts] = vi.mocked(useApi).mock.calls[0] as unknown as [Fn, unknown[], unknown];
    expect(deps).toEqual([2, 10, 'ACTIVE', 't-1', 'p-1']);
    expect(opts).toEqual({ enabled: false, refetchInterval: 500 });
    await expect(fetcher()).resolves.toBe(listed);
    expect(service.list).toHaveBeenCalledWith(filters);
  });

  it('passes no options when none are given', async () => {
    service.list.mockResolvedValue({ success: true, data: { credentials: [] } });

    useEABList();

    const [fetcher, deps, opts] = vi.mocked(useApi).mock.calls[0] as unknown as [Fn, unknown[], unknown];
    expect(deps).toEqual([undefined, undefined, undefined, undefined, undefined]);
    expect(opts).toBeUndefined();
    await fetcher();
    expect(service.list).toHaveBeenCalledWith(undefined);
  });
});
