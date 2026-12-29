/**
 * KMSService wire shapes (#2057): the crypto helpers post the server's
 * snake_case bodies (pkg/webservice/v1/rest/kms/types.go) to the routes the
 * KMS router serves (/hash, /random, /rewrap, /hmac/{name}, /hmac/{name}/verify,
 * /data-keys, /data-keys/wrapped, /backend/status), and map the server's
 * snake_case answers onto the SDK's camelCase response types. The API client
 * does no case conversion, so a mismatch here is a broken call.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { KMSService } from '../kms-service.js';
import { ApiClient } from '../../client/api-client.js';

function createMockApiClient(): ApiClient {
  return {
    get: vi.fn(),
    post: vi.fn(),
    put: vi.fn(),
    patch: vi.fn(),
    delete: vi.fn(),
  } as unknown as ApiClient;
}

/** The URL and body of the first POST the service sent. */
function posted(mockClient: ApiClient): { url: string; body: unknown } {
  const call = vi.mocked(mockClient.post).mock.calls[0];
  return { url: String(call?.[0]), body: call?.[1] };
}

function answer(mockClient: ApiClient, method: 'get' | 'post', data: unknown): void {
  vi.mocked(mockClient[method]).mockResolvedValue({ success: true, data } as never);
}

/**
 * A server that answers /hmac/{name} with mac and /hmac/{name}/verify with
 * the verdict valid.
 */
function answerMac(mockClient: ApiClient, mac: unknown, valid: unknown = true): void {
  vi.mocked(mockClient.post).mockImplementation((url: string) =>
    Promise.resolve({ success: true, data: url.endsWith('/verify') ? { valid } : mac } as never),
  );
}

/** Known answers: the base64 digests of "hello" (aGVsbG8=). */
const HELLO_DIGESTS: Readonly<Record<string, string>> = {
  SHA256: 'LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=',
  SHA384: 'WeF0h3dEjGnea4ANejO7+5/xtGPkQ1TDVTvNucZm+pASWjx5+QOXvfX2oT3oKGhP',
  SHA512: 'm3HSJL1i83hdltRq0+o9czGb+8KJDKra4t/3JRlnPKcjI8PZm6XBHXx6zG4UuMXaDEZjR1wuXDre9G9zvN7AQw==',
};

/** A 32-byte (AES-256) plaintext data key, the size the /data-keys route mints. */
const KEY32 = Buffer.alloc(32, 7).toString('base64');

describe('KMSService encrypt and decrypt wire shapes', () => {
  const notFound = { success: false, error: { code: 'HTTP_404', message: 'no route', status: 404 } };
  let service: KMSService;
  let mockClient: ApiClient;

  beforeEach(() => {
    mockClient = createMockApiClient();
    service = new KMSService(mockClient);
  });

  it('encrypt posts the snake_case body and maps the daemon answer', async () => {
    answer(mockClient, 'post', {
      key_id: 'k1', key_version: 3, ciphertext: 'Y2lwaGVy', nonce: 'bm9uY2U=', timestamp: 1700000000,
    });
    const resp = await service.encrypt({ keyId: 'k1', plaintext: 'aGVsbG8=', context: 'Y3R4', nonce: 'bm9uY2U=' });
    expect(posted(mockClient)).toEqual({
      url: '/v1/kms/encrypt',
      body: { key_id: 'k1', plaintext: 'aGVsbG8=', context: 'Y3R4', nonce: 'bm9uY2U=' },
    });
    expect(resp).toEqual({
      success: true,
      data: {
        status: { success: true, message: 'ok' },
        keyId: 'k1', keyVersion: 3, ciphertext: 'Y2lwaGVy', nonce: 'bm9uY2U=', timestamp: 1700000000,
      },
    });
  });

  it('decrypt posts the snake_case body and maps the daemon answer', async () => {
    answer(mockClient, 'post', { key_id: 'k1', key_version: 3, plaintext: 'aGVsbG8=', timestamp: 1700000000 });
    const resp = await service.decrypt({
      keyId: 'k1', ciphertext: 'Y2lwaGVy', context: 'Y3R4', nonce: 'bm9uY2U=', keyVersion: 3,
    });
    expect(posted(mockClient)).toEqual({
      url: '/v1/kms/decrypt',
      body: { key_id: 'k1', ciphertext: 'Y2lwaGVy', context: 'Y3R4', nonce: 'bm9uY2U=', key_version: 3 },
    });
    expect(resp).toEqual({
      success: true,
      data: {
        status: { success: true, message: 'ok' },
        keyId: 'k1', keyVersion: 3, plaintext: 'aGVsbG8=', timestamp: 1700000000,
      },
    });
  });

  it('leaves unset optional fields out of both bodies', async () => {
    answer(mockClient, 'post', { key_id: 'k1', key_version: 1, ciphertext: 'Y2lwaGVy', plaintext: '' });
    await service.encrypt({ keyId: 'k1', plaintext: 'aGVsbG8=' });
    const opened = await service.decrypt({ keyId: 'k1', ciphertext: 'Y2lwaGVy' });
    const bodies = vi.mocked(mockClient.post).mock.calls.map((c) => c[1]);
    expect(bodies.map((b) => Object.keys(b as object))).toEqual([
      ['key_id', 'plaintext'],
      ['key_id', 'ciphertext'],
    ]);
    // An empty plaintext is a valid one.
    expect(opened.data?.plaintext).toBe('');
  });

  // The webservice routes only /encrypt/{name} and /decrypt/{name}.
  it.each(['returned', 'thrown'])('uses the webservice routes after a %s 404', async (kind) => {
    const post = vi.mocked(mockClient.post);
    const missing = (): void => {
      if (kind === 'thrown') {
        post.mockRejectedValueOnce(Object.assign(new Error('404'), { status: 404 }));
      } else {
        post.mockResolvedValueOnce(notFound as never);
      }
    };
    missing();
    post.mockResolvedValueOnce({ success: true, data: { key_id: 'a/b', version: 4, ciphertext: 'Y2lwaGVy' } } as never);
    const sealed = await service.encrypt({ keyId: 'a/b', plaintext: 'aGVsbG8=', context: 'Y3R4' });
    missing();
    post.mockResolvedValueOnce({ success: true, data: { plaintext: 'aGVsbG8=' } } as never);
    const opened = await service.decrypt({ keyId: 'a/b', ciphertext: 'Y2lwaGVy', context: 'Y3R4' });

    expect(post.mock.calls[1]).toEqual(['/v1/kms/encrypt/a%2Fb', { plaintext: 'aGVsbG8=', context: 'Y3R4' }]);
    expect(post.mock.calls[3]).toEqual(['/v1/kms/decrypt/a%2Fb', { ciphertext: 'Y2lwaGVy', context: 'Y3R4' }]);
    expect(sealed.data).toMatchObject({ keyId: 'a/b', keyVersion: 4, ciphertext: 'Y2lwaGVy' });
    expect(opened.data).toMatchObject({ keyId: 'a/b', keyVersion: 0, plaintext: 'aGVsbG8=' });
  });

  it('keeps the first answer when neither route is there, and never drops a nonce or a key version', async () => {
    const post = vi.mocked(mockClient.post);
    post.mockResolvedValueOnce(notFound as never);
    post.mockResolvedValueOnce({ success: false, error: { code: 'HTTP_404', message: 'second', status: 404 } } as never);
    const both = await service.encrypt({ keyId: 'k1', plaintext: 'aGVsbG8=' });
    expect(both.error?.message).toBe('no route');
    expect(post).toHaveBeenCalledTimes(2);

    post.mockClear();
    post.mockResolvedValue(notFound as never);
    await service.encrypt({ keyId: 'k1', plaintext: 'aGVsbG8=', nonce: 'bm9uY2U=' });
    await service.decrypt({ keyId: 'k1', ciphertext: 'Y2lwaGVy', nonce: 'bm9uY2U=' });
    await service.decrypt({ keyId: 'k1', ciphertext: 'Y2lwaGVy', keyVersion: 2 });
    expect(post.mock.calls.map((c) => c[0])).toEqual(['/v1/kms/encrypt', '/v1/kms/decrypt', '/v1/kms/decrypt']);
  });

  it('does not try the second route after a refusal that is no 404', async () => {
    vi.mocked(mockClient.post).mockResolvedValue({
      success: false, error: { code: 'HTTP_403', message: 'denied', status: 403 },
    } as never);
    const resp = await service.decrypt({ keyId: 'k1', ciphertext: 'Y2lwaGVy' });
    expect(resp.error?.code).toBe('HTTP_403');
    expect(mockClient.post).toHaveBeenCalledTimes(1);
  });

  it('refuses a key version a number cannot hold exactly', async () => {
    const asked = await service.decrypt({ keyId: 'k1', ciphertext: 'Y2lwaGVy', keyVersion: 2 ** 53 });
    expect(asked.error?.code).toBe('INVALID_KEY_VERSION');
    expect(mockClient.post).not.toHaveBeenCalled();

    answer(mockClient, 'post', { key_id: 'k1', key_version: 2 ** 53, ciphertext: 'Y2lwaGVy', plaintext: 'aGVsbG8=' });
    const sealed = await service.encrypt({ keyId: 'k1', plaintext: 'aGVsbG8=' });
    const opened = await service.decrypt({ keyId: 'k1', ciphertext: 'Y2lwaGVy' });
    expect(sealed.error?.code).toBe('MALFORMED_KEY_VERSION');
    expect(opened.error?.code).toBe('MALFORMED_KEY_VERSION');
  });

  it('refuses an answer without a ciphertext, a usable nonce or a plaintext', async () => {
    answer(mockClient, 'post', { key_id: 'k1', key_version: 1 });
    expect((await service.encrypt({ keyId: 'k1', plaintext: 'aGVsbG8=' })).error?.code).toBe('MALFORMED_CIPHERTEXT');
    expect((await service.decrypt({ keyId: 'k1', ciphertext: 'Y2lwaGVy' })).error?.code).toBe('MALFORMED_PLAINTEXT');
    answer(mockClient, 'post', { key_id: 'k1', key_version: 1, ciphertext: 'Y2lwaGVy', nonce: '!' });
    expect((await service.encrypt({ keyId: 'k1', plaintext: 'aGVsbG8=' })).error?.code).toBe('MALFORMED_NONCE');
  });
});

describe('KMSService crypto wire shapes', () => {
  let service: KMSService;
  let mockClient: ApiClient;

  beforeEach(() => {
    mockClient = createMockApiClient();
    answer(mockClient, 'get', {});
    answer(mockClient, 'post', {});
    // A server whose HMAC tags verify: the known-broken backend's gate is
    // covered by its own tests below.
    service = new KMSService(mockClient, { hmacKnownBroken: false });
  });

  it('hash posts { data, hash } to /v1/kms/hash and maps digest', async () => {
    answer(mockClient, 'post', { hash: 'SHA-256', digest: HELLO_DIGESTS.SHA256 });
    const resp = await service.hash({ data: 'aGVsbG8=', algorithm: 'SHA256' as never });
    const { url, body } = posted(mockClient);
    expect(url.endsWith('/v1/kms/hash')).toBe(true);
    expect(body).toEqual({ data: 'aGVsbG8=', hash: 'SHA256', algorithm: 2 });
    expect(resp.data?.hash).toBe(HELLO_DIGESTS.SHA256);
    expect(resp.data?.algorithm).toBe('SHA256');
  });

  it.each([
    ['SHA-384', 'SHA384'],
    ['SHA-512', 'SHA512'],
  ])('hash maps the server name %s to %s', async (wire, sdk) => {
    answer(mockClient, 'post', { hash: wire, digest: HELLO_DIGESTS[sdk] });
    const resp = await service.hash({ data: 'aGVsbG8=', algorithm: sdk as never });
    expect(resp.success).toBe(true);
    expect(resp.data?.algorithm).toBe(sdk);
  });

  // Both listeners resolve an unspecified algorithm to SHA-256 (the Go REST
  // SDK's HashUnspecifiedLeavesServerDefault), so the sentinel is the default.
  it.each([
    ['the webservice', { hash: 'SHA-256', digest: HELLO_DIGESTS.SHA256 }],
    ['the daemon', { algorithm: 2, hash: HELLO_DIGESTS.SHA256, timestamp: 1700000000 }],
  ])('hash sends UNSPECIFIED as the SHA256 default and reports SHA256 from %s', async (_name, wire) => {
    answer(mockClient, 'post', wire);
    const resp = await service.hash({ data: 'aGVsbG8=', algorithm: 'UNSPECIFIED' as never });
    expect(posted(mockClient).body).toEqual({ data: 'aGVsbG8=', hash: 'SHA256', algorithm: 2 });
    expect(resp.success).toBe(true);
    expect(resp.data?.algorithm).toBe('SHA256');
    expect(resp.data?.hash).toBe(HELLO_DIGESTS.SHA256);
  });

  it('hash refuses an answer naming an unknown hash algorithm', async () => {
    answer(mockClient, 'post', { hash: 'MD5', digest: 'ZGlnZXN0' });
    const resp = await service.hash({ data: 'aGVsbG8=', algorithm: 'SHA256' as never });
    expect(resp.success).toBe(false);
    expect(resp.data).toBeUndefined();
    expect(resp.error?.code).toBe('UNEXPECTED_HASH_ALGORITHM');
  });

  it.each(['SHA1', 'SHA3_256', 'SHA3_512'])(
    'hash refuses hash algorithm %s the server would replace and posts nothing',
    async (alg) => {
      const resp = await service.hash({ data: 'aGVsbG8=', algorithm: alg as never });
      expect(resp.success).toBe(false);
      expect(resp.error?.code).toBe('UNSUPPORTED_HASH_ALGORITHM');
      expect(mockClient.post).not.toHaveBeenCalled();
    },
  );

  it('hash refuses an answer naming another algorithm than the one asked', async () => {
    answer(mockClient, 'post', { hash: 'SHA-256', digest: HELLO_DIGESTS.SHA256 });
    const resp = await service.hash({ data: 'aGVsbG8=', algorithm: 'SHA384' as never });
    expect(resp.success).toBe(false);
    expect(resp.data).toBeUndefined();
    expect(resp.error?.code).toBe('UNEXPECTED_HASH_ALGORITHM');
  });

  it.each([
    ['SHA256', 2],
    ['SHA384', 3],
    ['SHA512', 4],
  ])('hash sends %s as the daemon algorithm number %d too', async (sdk, num) => {
    answer(mockClient, 'post', { hash: sdk, digest: 'ZGlnZXN0' });
    await service.hash({ data: 'aGVsbG8=', algorithm: sdk as never });
    expect(posted(mockClient).body).toEqual({ data: 'aGVsbG8=', hash: sdk, algorithm: num });
  });

  it.each([
    ['SHA256', 2],
    ['SHA384', 3],
    ['SHA512', 4],
  ])('hash maps the daemon reply {algorithm, hash, timestamp} for %s', async (sdk, num) => {
    answer(mockClient, 'post', { algorithm: num, hash: HELLO_DIGESTS[sdk], timestamp: 1700000000 });
    const resp = await service.hash({ data: 'aGVsbG8=', algorithm: sdk as never });
    expect(resp.success).toBe(true);
    expect(resp.data?.algorithm).toBe(sdk);
    expect(resp.data?.hash).toBe(HELLO_DIGESTS[sdk]);
  });

  it.each([
    ['a daemon reply with no digest', { algorithm: 2, timestamp: 1700000000 }],
    ['a daemon reply with an empty digest', { algorithm: 2, hash: '' }],
    ['a daemon reply with a six-byte digest', { algorithm: 2, hash: 'ZGlnZXN0' }],
    ['a daemon reply with a SHA-384 length digest', { algorithm: 2, hash: HELLO_DIGESTS.SHA384 }],
    ['a daemon reply with a digest that is not base64', { algorithm: 2, hash: 'LPJNul!wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=' }],
    ['a webservice reply with an empty digest', { hash: 'SHA-256', digest: '' }],
    ['a webservice reply with a six-byte digest', { hash: 'SHA-256', digest: 'ZGlnZXN0' }],
    ['a webservice reply with a SHA-512 length digest', { hash: 'SHA-256', digest: HELLO_DIGESTS.SHA512 }],
  ])('hash refuses %s for a SHA256 request', async (_name, wire) => {
    answer(mockClient, 'post', wire);
    const resp = await service.hash({ data: 'aGVsbG8=', algorithm: 'SHA256' as never });
    expect(resp.success).toBe(false);
    expect(resp.data).toBeUndefined();
    expect(resp.error?.code).toBe('MALFORMED_DIGEST');
  });

  it('hash refuses a daemon reply naming another algorithm number than the one asked', async () => {
    answer(mockClient, 'post', { algorithm: 2, hash: 'ZGlnZXN0', timestamp: 1700000000 });
    const resp = await service.hash({ data: 'aGVsbG8=', algorithm: 'SHA384' as never });
    expect(resp.success).toBe(false);
    expect(resp.error?.code).toBe('UNEXPECTED_HASH_ALGORITHM');
  });

  it.each(['SHA256', 'SHA384', 'SHA512'])('hash refuses a %s digest-only reply that names no algorithm', async (alg) => {
    answer(mockClient, 'post', { digest: HELLO_DIGESTS[alg] });
    const resp = await service.hash({ data: 'aGVsbG8=', algorithm: alg as never });
    expect(resp.success).toBe(false);
    expect(resp.data).toBeUndefined();
    expect(resp.error?.code).toBe('UNEXPECTED_HASH_ALGORITHM');
  });

  it('gives each response its own status object', async () => {
    answer(mockClient, 'post', { hash: 'SHA-256', digest: HELLO_DIGESTS.SHA256 });
    const first = await service.hash({ data: 'aGVsbG8=', algorithm: 'SHA256' });
    const second = await new KMSService(mockClient).hash({ data: 'aGVsbG8=', algorithm: 'SHA256' });
    const firstStatus = first.data?.status;
    if (firstStatus === undefined) {
      throw new Error('hash answered no status');
    }
    firstStatus.success = false;
    firstStatus.message = 'changed';
    expect(second.data?.status).toEqual({ success: true, message: 'ok' });
    answer(mockClient, 'post', { bytes: 'AAEC' });
    const later = await service.generateRandom({ numBytes: 3 });
    expect(later.data?.status).toEqual({ success: true, message: 'ok' });
    expect(later.data?.status).not.toBe(second.data?.status);
  });

  it('hash refuses a reply with neither digest nor algorithm', async () => {
    answer(mockClient, 'post', { hash: 'ZGlnZXN0' });
    const resp = await service.hash({ data: 'aGVsbG8=', algorithm: 'SHA256' as never });
    expect(resp.success).toBe(false);
    expect(resp.error?.code).toBe('UNEXPECTED_HASH_ALGORITHM');
  });

  // SHA256 tag: 32 bytes, SHA384: 48, SHA512: 64 (base64).
  const TAG256 = 'A'.repeat(43) + '=';
  const TAG384 = 'A'.repeat(64);
  const TAG512 = 'A'.repeat(86) + '==';

  it.each([
    [undefined, 'SHA256', TAG256],
    ['UNSPECIFIED', 'SHA256', TAG256],
    ['SHA256', 'SHA256', TAG256],
    ['SHA384', 'SHA384', TAG384],
    ['SHA512', 'SHA512', TAG512],
  ])('hmac with %s posts { data, hash: %s } to /v1/kms/hmac/{name} and maps the tag', async (alg, wire, tag) => {
    answerMac(mockClient, { key_id: 'mac key', hmac: tag });
    const resp = await service.hmac({ keyId: 'mac key', message: 'bXNn', hashAlgorithm: alg as never });
    const { url, body } = posted(mockClient);
    expect(url.endsWith('/v1/kms/hmac/mac%20key')).toBe(true);
    expect(body).toEqual({ data: 'bXNn', hash: wire });
    // Computing a tag is one request: verifying it is verifyHMAC's own.
    expect(mockClient.post).toHaveBeenCalledTimes(1);
    expect(resp.success).toBe(true);
    expect(resp.data?.hmac).toBe(tag);
    expect(resp.data?.keyId).toBe('mac key');
    expect(resp.data?.hashAlgorithm).toBe(wire);
    expect(resp.data?.status.success).toBe(true);
  });

  it.each([
    ['no tag', { key_id: 'k' }],
    ['a tag that is not base64', { hmac: '!!!!' }],
    ['a tag of the wrong length', { hmac: 'AAEC' }],
  ])('hmac refuses an answer with %s', async (_name, data) => {
    answer(mockClient, 'post', data);
    const resp = await service.hmac({ keyId: 'k', message: 'bXNn' });
    expect(resp.success).toBe(false);
    expect(resp.error?.code).toBe('MALFORMED_HMAC');
  });

  it('hmac and verifyHMAC refuse a hash the server does not MAC with and send nothing', async () => {
    const mac = await service.hmac({ keyId: 'k', message: 'bXNn', hashAlgorithm: 'SHA1' as never });
    const ver = await service.verifyHMAC({ keyId: 'k', message: 'bXNn', hmac: 'bWFj', hashAlgorithm: 'SHA1' as never });
    for (const resp of [mac, ver]) {
      expect(resp.success).toBe(false);
      expect(resp.error?.code).toBe('UNSUPPORTED_HASH_ALGORITHM');
    }
    expect(mockClient.post).not.toHaveBeenCalled();
  });

  it.each([true, false])('verifyHMAC posts { data, hmac, hash } to /v1/kms/hmac/{name}/verify and maps valid=%s', async (valid) => {
    answer(mockClient, 'post', { valid });
    const resp = await service.verifyHMAC({ keyId: 'k1', message: 'bXNn', hmac: 'bWFj', hashAlgorithm: 'SHA384' });
    const { url, body } = posted(mockClient);
    expect(url.endsWith('/v1/kms/hmac/k1/verify')).toBe(true);
    expect(body).toEqual({ data: 'bXNn', hmac: 'bWFj', hash: 'SHA384' });
    expect(resp.success).toBe(true);
    expect(resp.data?.valid).toBe(valid);
    expect(resp.data?.keyId).toBe('k1');
  });

  it('verifyHMAC refuses an answer without a boolean verdict', async () => {
    answer(mockClient, 'post', { valid: 'true' });
    const resp = await service.verifyHMAC({ keyId: 'k1', message: 'bXNn', hmac: 'bWFj' });
    expect(resp.success).toBe(false);
    expect(resp.error?.code).toBe('MALFORMED_VERIFY_RESULT');
  });

  it('a fresh client verifies a tag another client generated', async () => {
    answerMac(mockClient, { key_id: 'k', hmac: TAG256 });
    const mac = await new KMSService(mockClient, { hmacKnownBroken: false }).hmac({ keyId: 'k', message: 'bXNn' });
    expect(mac.success).toBe(true);
    vi.mocked(mockClient.post).mockClear();
    const resp = await new KMSService(mockClient, { hmacKnownBroken: false }).verifyHMAC({ keyId: 'k', message: 'bXNn', hmac: mac.data?.hmac ?? '' });
    expect(resp.success).toBe(true);
    expect(resp.data?.valid).toBe(true);
    const { url, body } = posted(mockClient);
    expect(url.endsWith('/v1/kms/hmac/k/verify')).toBe(true);
    expect(body).toEqual({ data: 'bXNn', hmac: TAG256, hash: 'SHA256' });
  });

  it.each([
    ['answers valid=false', (c: ApiClient) => answerMac(c, { key_id: 'k', hmac: TAG256 }, false)],
    [
      'fails the verify request',
      (c: ApiClient) => {
        vi.mocked(c.post).mockImplementation((url: string) =>
          Promise.resolve(
            (url.endsWith('/verify')
              ? { success: false, error: { code: 'HTTP_500', message: 'boom' } }
              : { success: true, data: { key_id: 'k', hmac: TAG256 } }) as never,
          ),
        );
      },
    ],
  ])('on a working backend hmac answers the tag even when the verify route %s', async (_name, setup) => {
    // A key rotation or a transient verify error after the tag is computed
    // is no failure of the computation: hmac() never asks the verify route.
    setup(mockClient);
    const resp = await service.hmac({ keyId: 'k', message: 'bXNn' });
    expect(resp.success).toBe(true);
    expect(resp.data?.hmac).toBe(TAG256);
    expect(mockClient.post).toHaveBeenCalledTimes(1);
  });

  it('on a working backend a failed verify request keeps its own HTTP error', async () => {
    vi.mocked(mockClient.post).mockResolvedValue({ success: false, error: { code: 'HTTP_503', message: 'unavailable' } } as never);
    const resp = await service.verifyHMAC({ keyId: 'k', message: 'bXNn', hmac: TAG256 });
    expect(resp.success).toBe(false);
    expect(resp.error?.code).toBe('HTTP_503');
  });

  it.each([undefined, { hmacKnownBroken: true }])(
    'the known-broken backend (options %o) refuses hmac with HMAC_UNAVAILABLE and sends nothing',
    async (options) => {
      // The pinned go-quicbaas keys each HMAC with a fresh data key
      // (go-quicbaas#1782): its tags never verify, so none is computed.
      answerMac(mockClient, { key_id: 'k', hmac: TAG256 });
      const gated = new KMSService(mockClient, options);
      const resp = await gated.hmac({ keyId: 'k', message: 'bXNn' });
      expect(resp.success).toBe(false);
      expect(resp.error?.code).toBe('HMAC_UNAVAILABLE');
      expect(resp.data).toBeUndefined();
      expect(mockClient.post).not.toHaveBeenCalled();
      // Verification stays the server's verdict on the gated backend too.
      const ver = await gated.verifyHMAC({ keyId: 'k', message: 'bXNn', hmac: TAG256 });
      expect(ver.success).toBe(true);
      expect(ver.data?.valid).toBe(true);
    },
  );

  it('verifyHMAC accepts the tag, key, hash and key version hmac() answered', async () => {
    answerMac(mockClient, { key_id: 'k1', hmac: TAG384 });
    const mac = await service.hmac({ keyId: 'k1', message: 'bXNn', hashAlgorithm: 'SHA384' });
    expect(mac.success).toBe(true);
    const out = mac.data;
    if (out === undefined) {
      throw new Error('hmac answered no data');
    }
    expect(out.keyVersion).toBe(0);
    vi.mocked(mockClient.post).mockClear();
    answer(mockClient, 'post', { valid: true });
    const ver = await service.verifyHMAC({
      keyId: out.keyId,
      keyVersion: out.keyVersion,
      message: 'bXNn',
      hmac: out.hmac,
      hashAlgorithm: out.hashAlgorithm,
    });
    expect(ver.success).toBe(true);
    expect(ver.data?.valid).toBe(true);
    const { url, body } = posted(mockClient);
    expect(url.endsWith('/v1/kms/hmac/k1/verify')).toBe(true);
    expect(body).toEqual({ data: 'bXNn', hmac: TAG384, hash: 'SHA384' });
  });

  it('verifyHMAC refuses a key version and sends nothing', async () => {
    const resp = await service.verifyHMAC({ keyId: 'k1', message: 'bXNn', hmac: 'bWFj', keyVersion: 2 });
    expect(resp.success).toBe(false);
    expect(resp.error?.code).toBe('UNSUPPORTED_KEY_VERSION');
    expect(mockClient.post).not.toHaveBeenCalled();
  });

  it('generateRandom posts { num_bytes } to /v1/kms/random and maps bytes', async () => {
    answer(mockClient, 'post', { bytes: 'AAEC' });
    const resp = await service.generateRandom({ numBytes: 3 });
    const { url, body } = posted(mockClient);
    expect(url.endsWith('/v1/kms/random')).toBe(true);
    expect(body).toEqual({ num_bytes: 3 });
    expect(resp.data?.randomBytes).toBe('AAEC');
  });

  it('generateRandom maps the daemon listener random_bytes', async () => {
    answer(mockClient, 'post', { random_bytes: 'AAEC' });
    const resp = await service.generateRandom({ numBytes: 3 });
    expect(resp.success).toBe(true);
    expect(resp.data?.randomBytes).toBe('AAEC');
  });

  it('generateRandom refuses an answer with no random bytes', async () => {
    answer(mockClient, 'post', {});
    const resp = await service.generateRandom({ numBytes: 3 });
    expect(resp.success).toBe(false);
    expect(resp.data).toBeUndefined();
    expect(resp.error?.code).toBe('MISSING_RANDOM_BYTES');
  });

  it.each([
    ['bytes', '', 'empty'],
    ['random_bytes', '', 'empty'],
    ['bytes', 'AAE=', 'short'],
    ['random_bytes', 'AAE=', 'short'],
    ['bytes', 'AAECAw==', 'long'],
    ['random_bytes', 'AAECAw==', 'long'],
    ['bytes', 'AA!C', 'not base64'],
    ['random_bytes', 'AA!C', 'not base64'],
  ])('generateRandom refuses a %s draw of %j (%s) for 3 bytes', async (field, value) => {
    answer(mockClient, 'post', { [field]: value });
    const resp = await service.generateRandom({ numBytes: 3 });
    expect(resp.success).toBe(false);
    expect(resp.data).toBeUndefined();
    expect(resp.error?.code).toBe('SHORT_RANDOM_BYTES');
  });

  it.each(['bytes', 'random_bytes'])('generateRandom accepts a padded %s draw of exactly the count', async (field) => {
    answer(mockClient, 'post', { [field]: 'AAECAw==' });
    const resp = await service.generateRandom({ numBytes: 4 });
    expect(resp.success).toBe(true);
    expect(resp.data?.randomBytes).toBe('AAECAw==');
  });

  it('hash and generateRandom keep the daemon wire timestamp', async () => {
    answer(mockClient, 'post', { algorithm: 2, hash: HELLO_DIGESTS.SHA256, timestamp: 1700000000 });
    expect((await service.hash({ data: 'aGVsbG8=', algorithm: 'SHA256' })).data?.timestamp).toBe(1700000000);
    answer(mockClient, 'post', { random_bytes: 'AAEC', timestamp: 1700000001 });
    expect((await service.generateRandom({ numBytes: 3 })).data?.timestamp).toBe(1700000001);
  });

  it('hash and generateRandom fall back to receipt time when the reply has no timestamp', async () => {
    const before = Math.floor(Date.now() / 1000);
    answer(mockClient, 'post', { hash: 'SHA256', digest: HELLO_DIGESTS.SHA256 });
    const hashed = (await service.hash({ data: 'aGVsbG8=', algorithm: 'SHA256' })).data?.timestamp ?? 0;
    answer(mockClient, 'post', { bytes: 'AAEC' });
    const drawn = (await service.generateRandom({ numBytes: 3 })).data?.timestamp ?? 0;
    const after = Math.floor(Date.now() / 1000);
    for (const t of [hashed, drawn]) {
      expect(t).toBeGreaterThanOrEqual(before);
      expect(t).toBeLessThanOrEqual(after);
    }
  });

  it('generateDataKey posts { key_id } to /v1/kms/data-keys and maps both keys', async () => {
    answer(mockClient, 'post', { key_id: 'kek', plaintext_key: KEY32, encrypted_key: 'ZW5j' });
    const resp = await service.generateDataKey({ keyId: 'kek' });
    const { url, body } = posted(mockClient);
    expect(url.endsWith('/v1/kms/data-keys')).toBe(true);
    expect(body).toEqual({ key_id: 'kek' });
    expect(resp.data?.keyId).toBe('kek');
    expect(resp.data?.plaintextKey).toBe(KEY32);
    expect(resp.data?.encryptedKey).toBe('ZW5j');
  });

  // A plaintext data key without its wrapped copy cannot be recovered once
  // the caller drops it, so an answer missing either key is a refusal.
  for (const [name, wire] of [
    ['no encrypted_key', { key_id: 'kek', plaintext_key: KEY32 }],
    ['an empty encrypted_key', { key_id: 'kek', plaintext_key: KEY32, encrypted_key: '' }],
    ['no plaintext_key', { key_id: 'kek', encrypted_key: 'ZW5j' }],
    ['an empty plaintext_key', { key_id: 'kek', plaintext_key: '', encrypted_key: 'ZW5j' }],
  ] as const) {
    it(`generateDataKey refuses an answer with ${name}`, async () => {
      answer(mockClient, 'post', wire);
      const resp = await service.generateDataKey({ keyId: 'kek' });
      expect(resp.success).toBe(false);
      expect(resp.data).toBeUndefined();
      expect(resp.error?.code).toBe('MISSING_DATA_KEY');
    });
  }

  for (const [name, wire] of [
    ['no wrapped_key', { wrapping_key_id: 'wk' }],
    ['an empty wrapped_key', { wrapping_key_id: 'wk', wrapped_key: '' }],
  ] as const) {
    it(`generateWrappedDataKey refuses an answer with ${name}`, async () => {
      answer(mockClient, 'post', wire);
      const resp = await service.generateWrappedDataKey({ wrappingKeyId: 'wk' });
      expect(resp.success).toBe(false);
      expect(resp.data).toBeUndefined();
      expect(resp.error?.code).toBe('MISSING_WRAPPED_KEY');
    });
  }

  // A short plaintext or a wrapped copy that does not decode would be shown
  // as a generated key the caller cannot use, so each is a refusal.
  for (const [name, wire] of [
    ['a short plaintext_key', { key_id: 'kek', plaintext_key: 'cGxhaW4=', encrypted_key: 'ZW5j' }],
    ['a plaintext_key that is not base64', { key_id: 'kek', plaintext_key: '!'.repeat(44), encrypted_key: 'ZW5j' }],
    ['an encrypted_key that is not base64', { key_id: 'kek', plaintext_key: KEY32, encrypted_key: 'not base64!' }],
    ['an encrypted_key of zero bytes', { key_id: 'kek', plaintext_key: KEY32, encrypted_key: '====' }],
  ] as const) {
    it(`generateDataKey refuses an answer with ${name}`, async () => {
      answer(mockClient, 'post', wire);
      const resp = await service.generateDataKey({ keyId: 'kek' });
      expect(resp.success).toBe(false);
      expect(resp.data).toBeUndefined();
      expect(resp.error?.code).toBe('MALFORMED_DATA_KEY');
    });
  }

  it('generateWrappedDataKey refuses a wrapped_key that is not base64', async () => {
    answer(mockClient, 'post', { wrapping_key_id: 'wk', wrapped_key: 'not base64!' });
    const resp = await service.generateWrappedDataKey({ wrappingKeyId: 'wk' });
    expect(resp.success).toBe(false);
    expect(resp.data).toBeUndefined();
    expect(resp.error?.code).toBe('MALFORMED_WRAPPED_KEY');
  });

  it.each([
    ['generateDataKey', (s: KMSService) => s.generateDataKey({ keyId: 'kek' }), 'MISSING_DATA_KEY'],
    ['generateWrappedDataKey', (s: KMSService) => s.generateWrappedDataKey({ wrappingKeyId: 'wk' }), 'MISSING_WRAPPED_KEY'],
  ] as const)('%s refuses a bodyless 2xx answer', async (_name, call, code) => {
    answer(mockClient, 'post', '');
    const resp = await call(service);
    expect(resp.success).toBe(false);
    expect(resp.error?.code).toBe(code);
  });

  it('generateWrappedDataKey treats the UNSPECIFIED wrapping algorithm as unset', async () => {
    answer(mockClient, 'post', { wrapping_key_id: 'wk', wrapped_key: 'd3JhcA==' });
    const resp = await service.generateWrappedDataKey({ wrappingKeyId: 'wk', wrappingAlgorithm: 'UNSPECIFIED' });
    expect(resp.success).toBe(true);
    expect(posted(mockClient).body).toEqual({ wrapping_key_id: 'wk' });
  });

  it('generateDataKey sends algorithm and key_size when given', async () => {
    await service.generateDataKey({ keyId: 'kek', algorithm: 'AES_256', keySize: 256 });
    expect(posted(mockClient).body).toEqual({ key_id: 'kek', algorithm: 'AES_256', key_size: 256 });
  });

  // NaN and Infinity serialize as null, which the server reads as 0, its
  // default size: a bad size must fail, not mint a default key (#3107).
  it.each([
    ['NaN', Number.NaN],
    ['Infinity', Number.POSITIVE_INFINITY],
    ['-Infinity', Number.NEGATIVE_INFINITY],
    ['a fraction', 128.5],
    ['a negative size', -256],
    ['a string', '256'],
  ])('both data-key calls refuse %s as keySize and send nothing', async (_name, keySize) => {
    const plain = await service.generateDataKey({ keyId: 'kek', keySize: keySize as never });
    const wrapped = await service.generateWrappedDataKey({ wrappingKeyId: 'wk', keySize: keySize as never });
    for (const resp of [plain, wrapped]) {
      expect(resp.success).toBe(false);
      expect(resp.error?.code).toBe('INVALID_KEY_SIZE');
    }
    expect(mockClient.post).not.toHaveBeenCalled();
  });

  it('both data-key calls send keySize 0 as the documented default', async () => {
    await service.generateDataKey({ keyId: 'kek', keySize: 0 });
    await service.generateWrappedDataKey({ wrappingKeyId: 'wk', keySize: 0 });
    const calls = vi.mocked(mockClient.post).mock.calls;
    expect(calls[0]?.[1]).toEqual({ key_id: 'kek', key_size: 0 });
    expect(calls[1]?.[1]).toEqual({ wrapping_key_id: 'wk', key_size: 0 });
  });

  it('generateDataKey refuses a nonempty context and sends no request', async () => {
    const resp = await service.generateDataKey({ keyId: 'kek', context: 'Y3R4' });
    expect(resp.success).toBe(false);
    expect(resp.error?.code).toBe('UNSUPPORTED_CONTEXT');
    expect(mockClient.post).not.toHaveBeenCalled();
  });

  it.each([
    ['a Uint8Array', new Uint8Array([1, 2, 3])],
    ['a Buffer', Buffer.from('ctx')],
    ['null', null],
    ['a number', 7],
  ])('generateDataKey and generateWrappedDataKey refuse %s context and send no request', async (_name, context) => {
    const dk = await service.generateDataKey({ keyId: 'kek', context: context as never });
    const wk = await service.generateWrappedDataKey({ wrappingKeyId: 'wk', context: context as never });
    for (const resp of [dk, wk]) {
      expect(resp.success).toBe(false);
      expect(resp.error?.code).toBe('UNSUPPORTED_CONTEXT');
    }
    expect(mockClient.post).not.toHaveBeenCalled();
  });

  it('generateDataKey treats an empty context as unset', async () => {
    answer(mockClient, 'post', { key_id: 'kek', plaintext_key: KEY32, encrypted_key: 'ZW5j' });
    const resp = await service.generateDataKey({ keyId: 'kek', context: '' });
    expect(resp.success).toBe(true);
    expect(posted(mockClient).body).toEqual({ key_id: 'kek' });
  });

  it('generateWrappedDataKey refuses a nonempty context and sends no request', async () => {
    const resp = await service.generateWrappedDataKey({ wrappingKeyId: 'wk', context: 'Y3R4' });
    expect(resp.success).toBe(false);
    expect(resp.error?.code).toBe('UNSUPPORTED_CONTEXT');
    expect(mockClient.post).not.toHaveBeenCalled();
  });

  it('generateWrappedDataKey treats an empty context as unset', async () => {
    answer(mockClient, 'post', { wrapping_key_id: 'wk', wrapped_key: 'd3JhcA==' });
    const resp = await service.generateWrappedDataKey({ wrappingKeyId: 'wk', context: '' });
    expect(resp.success).toBe(true);
    expect(posted(mockClient).body).toEqual({ wrapping_key_id: 'wk' });
  });

  it('generateWrappedDataKey posts to /v1/kms/data-keys/wrapped and maps wrapped_key', async () => {
    answer(mockClient, 'post', { wrapping_key_id: 'wk', wrapped_key: 'd3JhcA==' });
    const resp = await service.generateWrappedDataKey({ wrappingKeyId: 'wk', keyAlgorithm: 'AES_256', keySize: 256 });
    const { url, body } = posted(mockClient);
    expect(url.endsWith('/v1/kms/data-keys/wrapped')).toBe(true);
    expect(body).toEqual({ wrapping_key_id: 'wk', key_algorithm: 'AES_256', key_size: 256 });
    expect(resp.data?.wrappingKeyId).toBe('wk');
    expect(resp.data?.wrappedKey).toBe('d3JhcA==');
  });

  it('generateWrappedDataKey reports UNSPECIFIED for the wrapping algorithm the server did not return', async () => {
    answer(mockClient, 'post', { wrapping_key_id: 'wk', wrapped_key: 'd3JhcA==' });
    const resp = await service.generateWrappedDataKey({ wrappingKeyId: 'wk' });
    expect(resp.success).toBe(true);
    // The field stays required for strict callers: a string, never undefined.
    const alg: string = resp.data?.wrappingAlgorithm ?? 'missing';
    expect(alg).toBe('UNSPECIFIED');
  });

  it('generateWrappedDataKey refuses an explicit wrapping algorithm and sends no request', async () => {
    const resp = await service.generateWrappedDataKey({
      wrappingKeyId: 'wk',
      wrappingAlgorithm: 'RSA_OAEP_SHA256' as never,
    });
    expect(resp.success).toBe(false);
    expect(resp.error?.message).toMatch(/wrapping algorithm/i);
    expect(mockClient.post).not.toHaveBeenCalled();
  });

  it('rewrap posts the key as source and destination to /v1/kms/rewrap and maps the answer', async () => {
    answer(mockClient, 'post', {
      source_key_id: 'kek',
      destination_key_id: 'kek',
      source_key_version: 4,
      dest_key_version: 5,
      ciphertext: 'bmV3',
      nonce: 'bm9uY2U=',
      timestamp: 1700000000,
    });
    const resp = await service.rewrap('kek', { ciphertext: 'b2xk', context: 'YWFk', nonce: 'b24=' });
    const { url, body } = posted(mockClient);
    expect(url.endsWith('/v1/kms/rewrap')).toBe(true);
    expect(body).toEqual({
      source_key_id: 'kek',
      destination_key_id: 'kek',
      ciphertext: 'b2xk',
      source_context: 'YWFk',
      source_nonce: 'b24=',
    });
    expect(resp.success).toBe(true);
    expect(resp.data).toEqual({
      status: { success: true, message: 'ok' },
      keyId: 'kek',
      sourceKeyVersion: 4,
      destKeyVersion: 5,
      ciphertext: 'bmV3',
      nonce: 'bm9uY2U=',
      timestamp: 1700000000,
    });
  });

  it('rewrap sends no context or nonce that is unset and answers no nonce the server did not', async () => {
    answer(mockClient, 'post', { source_key_id: 'k', source_key_version: 1, dest_key_version: 2, ciphertext: 'bmV3' });
    const resp = await service.rewrap('k', { ciphertext: 'b2xk' });
    expect(posted(mockClient).body).toEqual({ source_key_id: 'k', destination_key_id: 'k', ciphertext: 'b2xk' });
    expect(resp.success).toBe(true);
    expect(resp.data).not.toHaveProperty('nonce');
  });

  it.each([
    ['no ciphertext', { source_key_version: 1, dest_key_version: 2 }, 'MALFORMED_CIPHERTEXT'],
    ['a ciphertext that is not base64', { source_key_version: 1, dest_key_version: 2, ciphertext: '!!!!' }, 'MALFORMED_CIPHERTEXT'],
    ['no key versions', { ciphertext: 'bmV3' }, 'MALFORMED_KEY_VERSION'],
    ['a negative source key version', { source_key_version: -1, dest_key_version: 2, ciphertext: 'bmV3' }, 'MALFORMED_KEY_VERSION'],
    ['a negative destination key version', { source_key_version: 1, dest_key_version: -1, ciphertext: 'bmV3' }, 'MALFORMED_KEY_VERSION'],
    ['a fractional source key version', { source_key_version: 1.5, dest_key_version: 2, ciphertext: 'bmV3' }, 'MALFORMED_KEY_VERSION'],
    ['a fractional destination key version', { source_key_version: 1, dest_key_version: 1.5, ciphertext: 'bmV3' }, 'MALFORMED_KEY_VERSION'],
    ['an unsafe source key version', { source_key_version: Number.MAX_SAFE_INTEGER + 1, dest_key_version: 2, ciphertext: 'bmV3' }, 'MALFORMED_KEY_VERSION'],
    ['an unsafe destination key version', { source_key_version: 1, dest_key_version: Number.MAX_SAFE_INTEGER + 1, ciphertext: 'bmV3' }, 'MALFORMED_KEY_VERSION'],
    ['a NaN source key version', { source_key_version: Number.NaN, dest_key_version: 2, ciphertext: 'bmV3' }, 'MALFORMED_KEY_VERSION'],
    ['a NaN destination key version', { source_key_version: 1, dest_key_version: Number.NaN, ciphertext: 'bmV3' }, 'MALFORMED_KEY_VERSION'],
    ['a text source key version', { source_key_version: '1', dest_key_version: 2, ciphertext: 'bmV3' }, 'MALFORMED_KEY_VERSION'],
    ['a text destination key version', { source_key_version: 1, dest_key_version: '1', ciphertext: 'bmV3' }, 'MALFORMED_KEY_VERSION'],
    ['a nonce that is not base64', { source_key_version: 1, dest_key_version: 2, ciphertext: 'bmV3', nonce: '!!!!' }, 'MALFORMED_NONCE'],
    ['an empty nonce', { source_key_version: 1, dest_key_version: 2, ciphertext: 'bmV3', nonce: '' }, 'MALFORMED_NONCE'],
    ['a null nonce', { source_key_version: 1, dest_key_version: 2, ciphertext: 'bmV3', nonce: null }, 'MALFORMED_NONCE'],
    ['a nonce that is no text', { source_key_version: 1, dest_key_version: 2, ciphertext: 'bmV3', nonce: {} }, 'MALFORMED_NONCE'],
  ])('rewrap refuses an answer with %s', async (_name, data, code) => {
    answer(mockClient, 'post', data);
    const resp = await service.rewrap('k', { ciphertext: 'b2xk' });
    expect(resp.success).toBe(false);
    expect(resp.error?.code).toBe(code);
  });

  it('rewrap passes a server refusal through', async () => {
    vi.mocked(mockClient.post).mockResolvedValue({ success: false, error: { code: 'x', message: 'no key' } } as never);
    const resp = await service.rewrap('k', { ciphertext: 'b2xk' });
    expect(resp).toEqual({ success: false, error: { code: 'x', message: 'no key' } });
  });

  it('getBackendStatus maps backend_type, status, device and capabilities', async () => {
    answer(mockClient, 'get', {
      backend_type: 'software',
      status: 'ready',
      device: '/dev/x',
      capabilities: { sign: true },
    });
    const resp = await service.getBackendStatus();
    expect(String(vi.mocked(mockClient.get).mock.calls[0]?.[0]).endsWith('/v1/kms/backend/status')).toBe(true);
    expect(resp.data?.backendType).toBe('software');
    expect(resp.data?.backendStatus).toBe('ready');
    expect(resp.data?.device).toBe('/dev/x');
    expect(resp.data?.capabilities).toEqual({ sign: true });
  });

  it.each([
    ['an empty object', {}],
    ['null', null],
    ['no status', { backend_type: 'software' }],
    ['no backend type', { status: 'ready' }],
    ['a numeric status', { backend_type: 'software', status: 1 }],
    ['an object device', { backend_type: 'software', status: 'ready', device: { path: '/dev/x' } }],
    ['a numeric region', { backend_type: 'software', status: 'ready', region: 7 }],
    ['an object key id', { backend_type: 'software', status: 'ready', key_id: {} }],
    ['a pcr_banks string', { backend_type: 'tpm2', status: 'ready', pcr_banks: 'sha256' }],
    ['a non-integer pcr register', { backend_type: 'tpm2', status: 'ready', pcr_registers: [0, '7'] }],
    ['capabilities that are no boolean map', { backend_type: 'software', status: 'ready', capabilities: { sign: 'yes' } }],
    ['capabilities that are an array', { backend_type: 'software', status: 'ready', capabilities: [true] }],
  ])('getBackendStatus refuses a reply with %s', async (_name, data) => {
    answer(mockClient, 'get', data);
    const resp = await service.getBackendStatus();
    expect(resp.success).toBe(false);
    expect(resp.data).toBeUndefined();
    expect(resp.error?.code).toBe('MALFORMED_BACKEND_STATUS');
  });

  it.each([
    ['a null digest', { hash: 'SHA-256', digest: null }],
    ['a numeric digest', { digest: 7 }],
    ['a numeric hash name', { hash: 7, digest: HELLO_DIGESTS.SHA256 }],
  ])('hash refuses a reply with %s instead of throwing', async (_name, data) => {
    answer(mockClient, 'post', data);
    const resp = await service.hash({ data: 'aGVsbG8=', algorithm: 'SHA256' });
    expect(resp.success).toBe(false);
    expect(resp.error?.code).toBe('MALFORMED_DIGEST');
  });

  it.each([
    ['a null reply', null, 'MISSING_RANDOM_BYTES'],
    ['an empty string reply', '', 'MISSING_RANDOM_BYTES'],
    ['null bytes', { bytes: null }, 'MISSING_RANDOM_BYTES'],
    ['numeric bytes', { bytes: 3 }, 'SHORT_RANDOM_BYTES'],
  ])('generateRandom refuses %s instead of throwing', async (_name, data, code) => {
    answer(mockClient, 'post', data);
    const resp = await service.generateRandom({ numBytes: 3 });
    expect(resp.success).toBe(false);
    expect(resp.error?.code).toBe(code);
  });

  it('passes a refusal through unchanged', async () => {
    vi.mocked(mockClient.post).mockResolvedValue({ success: false, error: { code: 'x', message: 'no kms' } } as never);
    const resp = await service.hash({ data: 'aA==', algorithm: 'SHA256' as never });
    expect(resp.success).toBe(false);
    expect(resp.data).toBeUndefined();
  });

});

describe('KMSService local refusals follow throwOnError', () => {
  type Call = (s: KMSService) => Promise<unknown>;
  const cases: Array<[string, Call, string]> = [
    ['an unsupported hash algorithm', (s) => s.hash({ data: 'aGVsbG8=', algorithm: 'MD5' as never }), 'UNSUPPORTED_HASH_ALGORITHM'],
    ['a data-key context', (s) => s.generateDataKey({ keyId: 'k1', context: 'tenant' } as never), 'UNSUPPORTED_CONTEXT'],
    ['a wrapping algorithm', (s) => s.generateWrappedDataKey({ wrappingAlgorithm: 'RSA_OAEP' } as never), 'UNSUPPORTED_WRAPPING_ALGORITHM'],
    ['an HMAC key version', (s) => s.verifyHMAC({ keyId: 'k1', message: 'bXNn', hmac: 'bWFj', keyVersion: 1 }), 'UNSUPPORTED_KEY_VERSION'],
    ['a short random draw', (s) => s.generateRandom({ numBytes: 4 }), 'SHORT_RANDOM_BYTES'],
  ];

  function serviceOn(throwOnError: boolean): KMSService {
    const client = new ApiClient({ throwOnError });
    vi.spyOn(client, 'post').mockResolvedValue({ success: true, data: { bytes: 'AAEC' } } as never);
    return new KMSService(client);
  }

  it.each(cases)('rejects %s when the client throws on error', async (_name, call, code) => {
    await expect(call(serviceOn(true))).rejects.toMatchObject({ code });
  });

  it.each(cases)('resolves %s as a failed answer by default', async (_name, call, code) => {
    const resp = (await call(serviceOn(false))) as { success: boolean; error?: { code: string } };
    expect(resp.success).toBe(false);
    expect(resp.error?.code).toBe(code);
  });

  it('refuses an empty 2xx hash answer that came through ApiClient', async () => {
    // ApiClient answers a bodyless non-JSON 2xx response with data ''.
    const fetchMock = vi.fn().mockResolvedValue(
      new Response('', { status: 200, headers: { 'content-type': 'text/plain' } }),
    );
    vi.stubGlobal('fetch', fetchMock);
    try {
      const client = new ApiClient({ baseUrl: 'http://kms.test' });
      const resp = await new KMSService(client).hash({ data: 'aGVsbG8=', algorithm: 'SHA256' });
      expect(fetchMock).toHaveBeenCalled();
      expect(resp.success).toBe(false);
      expect(resp.data).toBeUndefined();
      expect(resp.error?.code).toBe('MALFORMED_DIGEST');
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
