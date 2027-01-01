/**
 * KMSService batch operations (#2057): batchEncrypt and batchDecrypt post the
 * snake_case bodies both listeners read (pkg/webservice/v1/rest/kms,
 * pkg/api/rest) and map the answer item by item, so a failed item is reported
 * beside the ones that succeeded.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { KMSService } from '../kms-service.js';
import type { ApiClient } from '../../client/api-client.js';

const b64 = (text: string): string => Buffer.from(text).toString('base64');

describe('KMSService batch operations', () => {
  const post = vi.fn();
  let service: KMSService;

  const answer = (data: unknown): void => {
    post.mockResolvedValue({ success: true, data });
  };

  beforeEach(() => {
    post.mockReset();
    service = new KMSService({ post } as unknown as ApiClient);
  });

  it('batchEncrypt posts the items and maps each result', async () => {
    answer({
      key_id: 'kek',
      key_version: 3,
      results: [
        { item_id: 'a', ciphertext: b64('sealed-a'), nonce: b64('nonce-a') },
        { ciphertext: b64('sealed-b') },
      ],
      success_count: 2,
      failure_count: 0,
      timestamp: 1700000000,
    });
    const resp = await service.batchEncrypt({
      keyId: 'kek',
      items: [{ itemId: 'a', plaintext: b64('first'), context: b64('aad') }, { plaintext: b64('second') }],
    });
    expect(post.mock.calls).toEqual([
      [
        '/v1/kms/batch-encrypt',
        {
          key_id: 'kek',
          items: [{ item_id: 'a', plaintext: b64('first'), context: b64('aad') }, { plaintext: b64('second') }],
        },
      ],
    ]);
    expect(resp).toEqual({
      success: true,
      data: {
        status: { success: true, message: 'ok' },
        keyId: 'kek',
        keyVersion: 3,
        results: [
          { itemId: 'a', ciphertext: b64('sealed-a'), nonce: b64('nonce-a') },
          { ciphertext: b64('sealed-b') },
        ],
        successCount: 2,
        failureCount: 0,
        timestamp: 1700000000,
      },
    });
  });

  it('batchDecrypt posts the items and reports a failed item beside a good one', async () => {
    answer({
      key_id: 'kek',
      results: [
        { item_id: 'bad', error: 'message authentication failed' },
        { item_id: 'good', plaintext: b64('kept') },
      ],
      success_count: 1,
      failure_count: 1,
      timestamp: 1700000000,
    });
    const resp = await service.batchDecrypt({
      keyId: 'kek',
      items: [
        { itemId: 'bad', ciphertext: b64('tampered'), context: b64('aad'), nonce: b64('nonce') },
        { itemId: 'good', ciphertext: b64('sealed') },
      ],
    });
    expect(post.mock.calls).toEqual([
      [
        '/v1/kms/batch-decrypt',
        {
          key_id: 'kek',
          items: [
            { item_id: 'bad', ciphertext: b64('tampered'), context: b64('aad'), nonce: b64('nonce') },
            { item_id: 'good', ciphertext: b64('sealed') },
          ],
        },
      ],
    ]);
    expect(resp).toEqual({
      success: true,
      data: {
        status: { success: true, message: 'ok' },
        keyId: 'kek',
        results: [
          { itemId: 'bad', error: 'message authentication failed' },
          { itemId: 'good', plaintext: b64('kept') },
        ],
        successCount: 1,
        failureCount: 1,
        timestamp: 1700000000,
      },
    });
  });

  it('batchEncrypt reports a failed item beside a good one', async () => {
    answer({ key_id: 'kek', key_version: 3, results: [{ error: 'refused' }, { ciphertext: b64('sealed') }] });
    const resp = await service.batchEncrypt({ keyId: 'kek', items: [{ plaintext: b64('x') }, { plaintext: b64('y') }] });
    expect(resp.data).toMatchObject({
      results: [{ error: 'refused' }, { ciphertext: b64('sealed') }],
      successCount: 1,
      failureCount: 1,
    });
  });

  it('batchEncrypt reports a batch in which every item failed', async () => {
    answer({ key_id: 'kek', key_version: 0, results: [{ error: 'refused' }] });
    const resp = await service.batchEncrypt({ keyId: 'kek', items: [{ plaintext: b64('x') }] });
    expect(resp.data).toMatchObject({ keyVersion: 0, results: [{ error: 'refused' }], successCount: 0, failureCount: 1 });
  });

  // The listeners leave an empty plaintext out of the result.
  it('batchDecrypt maps a result with neither plaintext nor error to an empty plaintext', async () => {
    answer({ key_id: 'kek', results: [{}] });
    const resp = await service.batchDecrypt({ keyId: 'kek', items: [{ ciphertext: b64('sealed') }] });
    expect(resp.data?.results).toEqual([{ plaintext: '' }]);
  });

  it.each([
    ['no results', { key_version: 1 }, 'MALFORMED_BATCH'],
    ['fewer results than items', { key_version: 1, results: [] }, 'MALFORMED_BATCH'],
    ['a result that is no object', { key_version: 1, results: ['x'] }, 'MALFORMED_BATCH'],
    ['the result of another item', { key_version: 1, results: [{ item_id: 'b', ciphertext: b64('s') }] }, 'MALFORMED_BATCH'],
    ['an error that is no text', { key_version: 1, results: [{ item_id: 'a', error: 5 }] }, 'MALFORMED_BATCH'],
    ['no ciphertext', { key_version: 1, results: [{ item_id: 'a' }] }, 'MALFORMED_CIPHERTEXT'],
    ['a ciphertext that is not base64', { key_version: 1, results: [{ item_id: 'a', ciphertext: '!!' }] }, 'MALFORMED_CIPHERTEXT'],
    ['a nonce that is not base64', { key_version: 1, results: [{ item_id: 'a', ciphertext: b64('s'), nonce: '!!' }] }, 'MALFORMED_NONCE'],
    ['no key version', { results: [{ item_id: 'a', ciphertext: b64('s') }] }, 'MALFORMED_KEY_VERSION'],
  ])('batchEncrypt refuses an answer with %s', async (_name, data, code) => {
    answer(data);
    const resp = await service.batchEncrypt({ keyId: 'kek', items: [{ itemId: 'a', plaintext: b64('x') }] });
    expect(resp.success).toBe(false);
    expect(resp.error?.code).toBe(code);
  });

  it.each([
    ['fewer results than items', { results: [] }, 'MALFORMED_BATCH'],
    ['the result of another item', { results: [{ item_id: 'b', plaintext: b64('s') }] }, 'MALFORMED_BATCH'],
    ['a plaintext that is not base64', { results: [{ item_id: 'a', plaintext: '!!' }] }, 'MALFORMED_PLAINTEXT'],
  ])('batchDecrypt refuses an answer with %s', async (_name, data, code) => {
    answer(data);
    const resp = await service.batchDecrypt({ keyId: 'kek', items: [{ itemId: 'a', ciphertext: b64('x') }] });
    expect(resp.success).toBe(false);
    expect(resp.error?.code).toBe(code);
  });

  it('passes a server refusal through', async () => {
    const refused = { success: false, error: { code: 'HTTP_400', message: 'batch items exceed maximum allowed' } };
    post.mockResolvedValue(refused);
    expect(await service.batchEncrypt({ keyId: 'kek', items: [] })).toEqual(refused);
    expect(await service.batchDecrypt({ keyId: 'kek', items: [] })).toEqual(refused);
  });
});
