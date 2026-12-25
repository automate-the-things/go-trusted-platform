/**
 * IAMService.verifyToken wire (#2067): POST /v1/iam/tokens/verify with
 * {token}; the server answers VerifyTokenResponse of
 * pkg/webservice/v1/rest/iam/types.go in snake_case, and the SDK maps it.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { IAMService } from '../iam-service.js';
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

describe('IAMService.verifyToken wire', () => {
  let mockClient: ApiClient;
  let service: IAMService;

  beforeEach(() => {
    mockClient = createMockApiClient();
    service = new IAMService(mockClient);
  });

  it('posts {token} to /v1/iam/tokens/verify and maps a valid answer', async () => {
    vi.mocked(mockClient.post).mockResolvedValue({
      success: true,
      data: {
        valid: true,
        subject: 'user-1',
        tenant_id: 'tenant-a',
        scopes: ['iam:read'],
        roles: ['admin'],
        expires_at: 1798761600,
      },
    });

    const result = await service.verifyToken({ token: 'tok-1' });

    expect(mockClient.post).toHaveBeenCalledTimes(1);
    expect(mockClient.post).toHaveBeenCalledWith('/v1/iam/tokens/verify', { token: 'tok-1' });
    expect(result).toEqual({
      success: true,
      data: {
        valid: true,
        userId: 'user-1',
        tenantId: 'tenant-a',
        scopes: ['iam:read'],
        roles: ['admin'],
        expiresAt: 1798761600,
      },
    });
  });

  it('maps the foreign tenant answer: valid=false, reason foreign_tenant, no claims', async () => {
    vi.mocked(mockClient.post).mockResolvedValue({
      success: true,
      data: { valid: false, reason: 'foreign_tenant' },
    });

    const result = await service.verifyToken({ token: 'tok-other' });

    expect(result).toEqual({
      success: true,
      data: { valid: false, reason: 'foreign_tenant' },
    });
    expect(result.data).not.toHaveProperty('userId');
    expect(result.data).not.toHaveProperty('timestamp');
  });

  it('returns the 503 of a server with no token verifier as it is', async () => {
    const refusal = {
      success: false,
      error: { code: 'SERVICE_UNAVAILABLE', message: 'token verifier is not configured', status: 503 },
    };
    vi.mocked(mockClient.post).mockResolvedValue(refusal);

    const result = await service.verifyToken({ token: 'tok-1' });

    expect(result).toBe(refusal);
    expect(result.error?.status).toBe(503);
  });

  it('refuses a success that carries no valid verdict', async () => {
    vi.mocked(mockClient.post).mockResolvedValue({ success: true, data: {} });

    const result = await service.verifyToken({ token: 'tok-1' });

    expect(result.success).toBe(false);
    expect(result.data).toBeUndefined();
  });

  it('no longer offers createToken or revokeToken', () => {
    const methods = service as unknown as Record<string, unknown>;
    expect(methods.createToken).toBeUndefined();
    expect(methods.revokeToken).toBeUndefined();
  });
});
