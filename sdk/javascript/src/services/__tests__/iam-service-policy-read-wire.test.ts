/**
 * IAMService testPolicy and listPolicies map the REST replies onto the
 * SDK's typed responses (#1958): a simulation keeps its matched policy and
 * rule, and a listed policy's spec_yaml (protobuf bytes, base64 on the
 * wire) is YAML text a write call can send back.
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

const yaml = 'name: readers\nspec:\n  rules:\n    - name: read-all\n      effect: allow\n      actions: [read]\n      resources: ["*"]\n';

function base64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = '';
  bytes.forEach((b) => (binary += String.fromCharCode(b)));
  return btoa(binary);
}

describe('IAMService policy read wire', () => {
  let mockClient: ApiClient;
  let service: IAMService;

  beforeEach(() => {
    mockClient = createMockApiClient();
    service = new IAMService(mockClient);
  });

  it('testPolicy maps matched_policy, matched_rule and evaluation_time_ns', async () => {
    vi.mocked(mockClient.post).mockResolvedValue({
      success: true,
      data: {
        allowed: true,
        matched_policy: 'readers',
        matched_rule: 'read-all',
        evaluation_time_ns: 1234,
        timestamp: '2026-01-01T00:00:00Z',
      },
    });

    const r = await service.testPolicy({ tenantId: 't1', subjectId: 'u1', action: 'read', resource: 'devices/1' });

    expect(r.success).toBe(true);
    expect(r.data).toEqual({
      allowed: true,
      matchedPolicy: 'readers',
      matchedRule: 'read-all',
      evaluationTimeNs: 1234,
      timestamp: '2026-01-01T00:00:00Z',
    });
  });

  it('a failed testPolicy reply passes through unchanged', async () => {
    const failed = { success: false, error: { code: 'NOT_IMPLEMENTED', message: 'no' } };
    vi.mocked(mockClient.post).mockResolvedValue(failed);
    const r = await service.testPolicy({ tenantId: 't1', subjectId: 'u1', action: 'read', resource: 'x' });
    expect(r).toEqual(failed);
  });

  it('listPolicies decodes the base64 specYaml to YAML text a write call sends back', async () => {
    vi.mocked(mockClient.get).mockResolvedValue({
      success: true,
      data: {
        policies: [
          { name: 'readers', tenantId: 't1', priority: 10, specYaml: base64(yaml), createdAt: 'c', updatedAt: 'u' },
          { name: 'empty', tenantId: 't1', priority: 1, specYaml: '', createdAt: 'c', updatedAt: 'u' },
        ],
        total: 2,
        timestamp: 'x',
      },
    });
    vi.mocked(mockClient.put).mockResolvedValue({ success: true, data: {} });

    const listed = await service.listPolicies({ tenantId: 't1' });
    const first = listed.data?.policies[0];
    expect(first?.specYaml).toBe(yaml);
    expect(listed.data?.policies[1]?.specYaml).toBe('');
    expect(listed.data?.total).toBe(2);

    await service.updatePolicy({ tenantId: 't1', policyName: 'readers', specYaml: first?.specYaml ?? '' });
    const [, body] = vi.mocked(mockClient.put).mock.calls[0] ?? [];
    expect((body as { spec_yaml?: string }).spec_yaml).toBe(yaml);
  });
});
