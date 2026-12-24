/**
 * IAMService.listPolicies spec contract (#2054).
 *
 * The list route sends each policy's spec bytes base64-encoded, and
 * listPolicies keeps that published contract: it returns the listing as
 * received. decodeIAMPolicySpec turns a listed spec into the YAML text, so a
 * listed spec can go back to createPolicy as plain YAML.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { IAMService, decodeIAMPolicySpec } from '../iam-service.js';
import type { ApiClient } from '../../client/api-client.js';

function createMockApiClient(): ApiClient {
  return {
    get: vi.fn(),
    post: vi.fn(),
    put: vi.fn(),
    patch: vi.fn(),
    delete: vi.fn(),
  } as unknown as ApiClient;
}

const SPEC =
  'apiVersion: iam/v1\nkind: Policy\nspec:\n  rules:\n    - effect: allow\n      actions: ["read"]\n';
const b64 = (s: string): string => Buffer.from(s, 'utf8').toString('base64');

describe('IAMService.listPolicies spec contract', () => {
  let mockClient: ApiClient;
  let service: IAMService;

  beforeEach(() => {
    mockClient = createMockApiClient();
    vi.mocked(mockClient.post).mockResolvedValue({ success: true, data: {} });
    service = new IAMService(mockClient);
  });

  function listing(policies: Record<string, unknown>[]) {
    vi.mocked(mockClient.get).mockResolvedValue({
      success: true,
      data: { policies, total: policies.length, timestamp: 'now' },
    });
  }

  it('returns a base64 specYaml as the list route sent it', async () => {
    listing([{ name: 'p1', tenantId: 't1', priority: 1, specYaml: b64(SPEC) }]);
    const res = await service.listPolicies({ tenantId: 't1' });
    expect(res.data?.policies[0]?.specYaml).toBe(b64(SPEC));
  });

  it('returns the listing unchanged', async () => {
    const policies = [{ name: 'p1', tenant_id: 't1', priority: 1, spec_yaml: b64(SPEC) }];
    listing(policies);
    const res = await service.listPolicies({ tenantId: 't1' });
    expect(res.data?.policies).toEqual(policies);
  });

  it('round-trips: a decoded listed spec passed to createPolicy posts the plain YAML', async () => {
    listing([{ name: 'p1', tenantId: 't1', priority: 3, specYaml: b64(SPEC) }]);
    const res = await service.listPolicies({ tenantId: 't1' });
    const listed = res.data?.policies[0];
    if (!listed) {
      throw new Error('no policy listed');
    }
    await service.createPolicy({
      tenantId: 't1',
      name: 'p1-copy',
      priority: listed.priority,
      specYaml: decodeIAMPolicySpec(listed.specYaml),
    });
    expect(mockClient.post).toHaveBeenCalledWith(
      '/v1/iam/tenants/t1/policies',
      expect.objectContaining({ spec_yaml: SPEC })
    );
  });

  it('round-trips: a listed spec passed straight to createPolicy posts the plain YAML', async () => {
    listing([{ name: 'p1', tenantId: 't1', priority: 3, specYaml: b64(SPEC) }]);
    const res = await service.listPolicies({ tenantId: 't1' });
    const listed = res.data?.policies[0];
    if (!listed) {
      throw new Error('no policy listed');
    }
    await service.createPolicy({ tenantId: 't1', name: 'p1-copy', priority: listed.priority, specYaml: listed.specYaml });
    expect(mockClient.post).toHaveBeenCalledWith(
      '/v1/iam/tenants/t1/policies',
      expect.objectContaining({ spec_yaml: SPEC })
    );
    await service.validatePolicy({ tenantId: 't1', specYaml: listed.specYaml });
    expect(mockClient.post).toHaveBeenLastCalledWith(
      '/v1/iam/tenants/t1/policies/validate',
      { tenant_id: 't1', spec_yaml: SPEC }
    );
    vi.mocked(mockClient.put).mockResolvedValue({ success: true, data: {} });
    await service.updatePolicy({ tenantId: 't1', policyName: 'p1', specYaml: listed.specYaml });
    expect(mockClient.put).toHaveBeenCalledWith(
      '/v1/iam/tenants/t1/policies/p1',
      expect.objectContaining({ spec_yaml: SPEC })
    );
  });

  it('passes a failed listing through untouched', async () => {
    vi.mocked(mockClient.get).mockResolvedValue({
      success: false,
      error: { code: 'X', message: 'boom' },
    });
    const res = await service.listPolicies({ tenantId: 't1' });
    expect(res.success).toBe(false);
  });
});

describe('decodeIAMPolicySpec', () => {
  it('decodes base64 of UTF-8 text', () => {
    expect(decodeIAMPolicySpec(b64(SPEC))).toBe(SPEC);
  });

  it('leaves plain YAML as it is', () => {
    expect(decodeIAMPolicySpec(SPEC)).toBe(SPEC);
    expect(decodeIAMPolicySpec('a: b')).toBe('a: b');
  });

  it('leaves base64-looking text that does not decode to text alone', () => {
    const binary = Buffer.from([0xff, 0xfe, 0x00, 0x01]).toString('base64');
    expect(decodeIAMPolicySpec(binary)).toBe(binary);
  });
});

describe('IAMService.getPolicy spec decoding', () => {
  let mockClient: ApiClient;
  let service: IAMService;

  beforeEach(() => {
    mockClient = createMockApiClient();
    service = new IAMService(mockClient);
  });

  it('decodes a base64 spec to the YAML text', async () => {
    vi.mocked(mockClient.get).mockResolvedValue({
      success: true,
      data: { name: 'p1', tenant_id: 't1', priority: 1, spec_yaml: b64(SPEC) },
    });
    const res = await service.getPolicy('t1', 'p1');
    expect(res.data?.policy.name).toBe('p1');
    expect(res.data?.policy.specYaml).toBe(SPEC);
  });

  it('leaves a plain YAML spec as it is', async () => {
    vi.mocked(mockClient.get).mockResolvedValue({
      success: true,
      data: { policy: { name: 'p1', tenantId: 't1', priority: 1, specYaml: SPEC }, timestamp: 'now' },
    });
    const res = await service.getPolicy('t1', 'p1');
    expect(res.data?.policy.specYaml).toBe(SPEC);
    expect(res.data?.timestamp).toBe('now');
  });
});
