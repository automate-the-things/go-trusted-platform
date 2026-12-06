/**
 * IAMService createPolicy and updatePolicy send the snake_case policy body
 * the REST handlers decode (#2054).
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
  } as unknown as ApiClient;
}

describe('IAMService policy write wire', () => {
  let mockClient: ApiClient;
  let service: IAMService;

  beforeEach(() => {
    mockClient = createMockApiClient();
    service = new IAMService(mockClient);
  });

  it('createPolicy posts the snake_case body with spec_yaml', async () => {
    vi.mocked(mockClient.post).mockResolvedValue({ success: true, data: {} });

    await service.createPolicy({
      tenantId: 't1',
      name: 'p1',
      description: 'd',
      priority: 5,
      specYaml: 'rules: []',
      labels: { a: 'b' },
    });

    expect(mockClient.post).toHaveBeenCalledTimes(1);
    const [url, body] = vi.mocked(mockClient.post).mock.calls[0] ?? [];
    expect(url).toBe('/v1/iam/tenants/t1/policies');
    expect(body).toEqual({
      tenant_id: 't1',
      name: 'p1',
      description: 'd',
      priority: 5,
      spec_yaml: 'rules: []',
      labels: { a: 'b' },
    });
  });

  it('createPolicy sends specYaml as the plain YAML text the server parses, never base64', async () => {
    vi.mocked(mockClient.post).mockResolvedValue({ success: true, data: {} });
    const yaml = 'spec:\n  rules:\n    - name: read\n      actions: ["iam:get"]\n';

    await service.createPolicy({ tenantId: 't1', name: 'p1', specYaml: yaml });

    const body = vi.mocked(mockClient.post).mock.calls[0]?.[1] as { spec_yaml: string };
    expect(body.spec_yaml).toBe(yaml);
    expect(body.spec_yaml).not.toBe(btoa(yaml));
  });

  it('updatePolicy puts the snake_case body with spec_yaml and no camelCase keys', async () => {
    vi.mocked(mockClient.put).mockResolvedValue({ success: true, data: {} });

    await service.updatePolicy({
      tenantId: 't1',
      policyName: 'p1',
      specYaml: 'rules: []',
      priority: 2,
    });

    expect(mockClient.put).toHaveBeenCalledTimes(1);
    const [url, body] = vi.mocked(mockClient.put).mock.calls[0] ?? [];
    expect(url).toBe('/v1/iam/tenants/t1/policies/p1');
    expect(JSON.parse(JSON.stringify(body))).toEqual({
      tenant_id: 't1',
      spec_yaml: 'rules: []',
      priority: 2,
    });
  });

  // The REST handler answers a policy write with the bare snake_case
  // PolicyResponse (pkg/webservice/v1/rest/iam/types.go); callers read
  // IAMPolicyResponse.policy.
  const restPolicy = {
    name: 'p1',
    tenant_id: 't1',
    description: 'd',
    priority: 5,
    spec_yaml: 'rules: []',
    labels: { a: 'b' },
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-02T00:00:00Z',
  };
  const wantPolicy = {
    name: 'p1',
    tenantId: 't1',
    description: 'd',
    priority: 5,
    specYaml: 'rules: []',
    labels: { a: 'b' },
    createdAt: '2026-12-01T00:00:00Z',
    updatedAt: '2026-12-02T00:00:00Z',
  };

  it('createPolicy returns the REST reply as IAMPolicyResponse.policy', async () => {
    vi.mocked(mockClient.post).mockResolvedValue({ success: true, data: restPolicy });

    const res = await service.createPolicy({ tenantId: 't1', name: 'p1', specYaml: 'rules: []' });

    expect(res.success).toBe(true);
    expect(res.data?.policy).toEqual(wantPolicy);
    expect(res.data?.policy.name).toBe('p1');
  });

  it('updatePolicy returns the REST reply as IAMPolicyResponse.policy', async () => {
    vi.mocked(mockClient.put).mockResolvedValue({ success: true, data: restPolicy });

    const res = await service.updatePolicy({ tenantId: 't1', policyName: 'p1', priority: 5 });

    expect(res.success).toBe(true);
    expect(res.data?.policy).toEqual(wantPolicy);
  });

  it('policy writes pass a failed reply through unchanged', async () => {
    const failed = { success: false, error: { code: 'X', message: 'no' } };
    vi.mocked(mockClient.post).mockResolvedValue(failed);
    vi.mocked(mockClient.put).mockResolvedValue(failed);

    expect(await service.createPolicy({ tenantId: 't1', name: 'p1', specYaml: 'x' })).toBe(failed);
    expect(await service.updatePolicy({ tenantId: 't1', policyName: 'p1' })).toBe(failed);
  });
});
