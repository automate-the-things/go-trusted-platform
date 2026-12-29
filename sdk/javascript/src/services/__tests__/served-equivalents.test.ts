/**
 * Calls that used a method or path neither REST listener serves, moved to the
 * served operation (pkg/webservice/v1/testdata/routes.golden).
 */

import { describe, it, expect, vi } from 'vitest';
import { CAService } from '../ca-service.js';
import { IAMService } from '../iam-service.js';
import { KMSService } from '../kms-service.js';
import type { ApiClient } from '../../client/api-client.js';

const refusal = { success: false, error: { code: 'forbidden', message: 'no' } };

/** A client with only the named method: any other one throws. */
function clientWith(method: 'get' | 'post' | 'put', answer: unknown) {
  const call = vi.fn().mockResolvedValue(answer);
  return { call, client: { [method]: call } as unknown as ApiClient };
}

describe('SDK calls on their served operation', () => {
  it('assignRole posts to the role path, with every segment escaped', async () => {
    const { call, client } = clientWith('post', { success: true, data: {} });
    await new IAMService(client).assignRole({ tenantId: 't/1', userId: 'u1', roleId: 'r/1' });
    expect(call.mock.calls).toEqual([['/v1/iam/tenants/t%2F1/users/u1/roles/r%2F1']]);
  });

  it('updateKeyStatus puts the status and maps the server answer', async () => {
    const { call, client } = clientWith('put', {
      success: true,
      data: { key_id: 'k1', version: 2, status: 'DISABLED' },
    });
    const res = await new KMSService(client).updateKeyStatus({ keyId: 'k1', version: 2, status: 'DISABLED' });
    expect(call.mock.calls).toEqual([['/v1/kms/keys/k1/status', { version: 2, status: 'DISABLED' }]]);
    expect(res.data).toMatchObject({ keyId: 'k1', version: 2, keyStatus: 'DISABLED', status: { success: true } });
  });

  it('updateKeyStatus passes a refusal through', async () => {
    const { client } = clientWith('put', refusal);
    expect(await new KMSService(client).updateKeyStatus({ keyId: 'k1', status: 'ENABLED' })).toEqual(refusal);
  });

  it('downloadCRL returns the DER bytes of the /crl answer', async () => {
    const { call, client } = clientWith('get', { success: true, data: { crl: { data: 'MIL/' } } });
    const res = await new CAService(client).downloadCRL();
    expect(call.mock.calls).toEqual([['/v1/ca/crl']]);
    expect([...new Uint8Array(res.data ?? new ArrayBuffer(0))]).toEqual([0x30, 0x82, 0xff]);
  });

  it('downloadBundle returns the PEM text of the /bundle answer', async () => {
    const pem = '-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n';
    const { call, client } = clientWith('get', { success: true, data: { bundle: { pem: btoa(pem) } } });
    const res = await new CAService(client).downloadBundle();
    expect(call.mock.calls).toEqual([['/v1/ca/bundle']]);
    expect(res.data).toBe(pem);
  });

  it('the CA downloads pass a refusal through', async () => {
    const { client } = clientWith('get', refusal);
    const service = new CAService(client);
    expect(await service.downloadCRL()).toEqual(refusal);
    expect(await service.downloadBundle()).toEqual(refusal);
  });
});
