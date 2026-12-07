/**
 * KMSService wire shapes (#2057): the crypto helpers post the server's
 * snake_case bodies (pkg/webservice/v1/rest/kms/types.go) to the routes the
 * KMS router serves (/hash, /random, /hmac/{name}, /hmac/{name}/verify,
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

/** Known answers: the base64 digests of "hello" (aGVsbG8=). */
const HELLO_DIGESTS: Readonly<Record<string, string>> = {
  SHA256: 'LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=',
  SHA384: 'WeF0h3dEjGnea4ANejO7+5/xtGPkQ1TDVTvNucZm+pASWjx5+QOXvfX2oT3oKGhP',
  SHA512: 'm3HSJL1i83hdltRq0+o9czGb+8KJDKra4t/3JRlnPKcjI8PZm6XBHXx6zG4UuMXaDEZjR1wuXDre9G9zvN7AQw==',
};

describe('KMSService crypto wire shapes', () => {
  let service: KMSService;
  let mockClient: ApiClient;

  beforeEach(() => {
    mockClient = createMockApiClient();
    answer(mockClient, 'get', {});
    answer(mockClient, 'post', {});
    service = new KMSService(mockClient);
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

  it('hash refuses a reply with neither digest nor algorithm', async () => {
    answer(mockClient, 'post', { hash: 'ZGlnZXN0' });
    const resp = await service.hash({ data: 'aGVsbG8=', algorithm: 'SHA256' as never });
    expect(resp.success).toBe(false);
    expect(resp.error?.code).toBe('UNEXPECTED_HASH_ALGORITHM');
  });

  // The pinned KMS backend generates a fresh key for each MAC computation, so
  // a tag it returns never verifies (Tenant ruling, PR #2516): hmac and
  // verifyHMAC fail closed with UNSUPPORTED and send no request.
  it.each([undefined, 'SHA256', 'SHA384', 'SHA512', 'SHA1'])(
    'hmac and verifyHMAC refuse as unsupported with hash algorithm %s and send nothing',
    async (alg) => {
      const hashAlgorithm = alg as never;
      const mac = await service.hmac({ keyId: 'k', message: 'bXNn', hashAlgorithm });
      const ver = await service.verifyHMAC({ keyId: 'k', message: 'bXNn', hmac: 'bWFj', hashAlgorithm });
      for (const resp of [mac, ver]) {
        expect(resp.success).toBe(false);
        expect(resp.data).toBeUndefined();
        expect(resp.error?.code).toBe('UNSUPPORTED');
        expect(resp.error?.message).toContain('cannot verify HMAC tags');
      }
      expect(mockClient.post).not.toHaveBeenCalled();
      expect(mockClient.get).not.toHaveBeenCalled();
    },
  );

  it('verifyHMAC refuses as unsupported with any key version and sends nothing', async () => {
    const resp = await service.verifyHMAC({ keyId: 'k1', message: 'bXNn', hmac: 'bWFj', keyVersion: 2 });
    expect(resp.success).toBe(false);
    expect(resp.error?.code).toBe('UNSUPPORTED');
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

  it('hash, generateRandom and getKeyVersions keep the daemon wire timestamp', async () => {
    answer(mockClient, 'post', { algorithm: 2, hash: HELLO_DIGESTS.SHA256, timestamp: 1700000000 });
    expect((await service.hash({ data: 'aGVsbG8=', algorithm: 'SHA256' })).data?.timestamp).toBe(1700000000);
    answer(mockClient, 'post', { random_bytes: 'AAEC', timestamp: 1700000001 });
    expect((await service.generateRandom({ numBytes: 3 })).data?.timestamp).toBe(1700000001);
    answer(mockClient, 'get', { versions: [], has_more: false, timestamp: 1700000002 });
    expect((await service.getKeyVersions({ keyId: 'k1' })).data?.timestamp).toBe(1700000002);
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
    answer(mockClient, 'post', { key_id: 'kek', plaintext_key: 'cGxhaW4=', encrypted_key: 'ZW5j' });
    const resp = await service.generateDataKey({ keyId: 'kek' });
    const { url, body } = posted(mockClient);
    expect(url.endsWith('/v1/kms/data-keys')).toBe(true);
    expect(body).toEqual({ key_id: 'kek' });
    expect(resp.data?.keyId).toBe('kek');
    expect(resp.data?.plaintextKey).toBe('cGxhaW4=');
    expect(resp.data?.encryptedKey).toBe('ZW5j');
  });

  // A plaintext data key without its wrapped copy cannot be recovered once
  // the caller drops it, so an answer missing either key is a refusal.
  for (const [name, wire] of [
    ['no encrypted_key', { key_id: 'kek', plaintext_key: 'cGxhaW4=' }],
    ['an empty encrypted_key', { key_id: 'kek', plaintext_key: 'cGxhaW4=', encrypted_key: '' }],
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

  it('generateDataKey sends algorithm and key_size when given', async () => {
    await service.generateDataKey({ keyId: 'kek', algorithm: 'AES256' as never, keySize: 256 });
    expect(posted(mockClient).body).toEqual({ key_id: 'kek', algorithm: 'AES256', key_size: 256 });
  });

  it('generateDataKey refuses a nonempty context and sends no request', async () => {
    const resp = await service.generateDataKey({ keyId: 'kek', context: 'Y3R4' });
    expect(resp.success).toBe(false);
    expect(resp.error?.code).toBe('UNSUPPORTED_CONTEXT');
    expect(mockClient.post).not.toHaveBeenCalled();
  });

  it('generateDataKey treats an empty context as unset', async () => {
    answer(mockClient, 'post', { key_id: 'kek', plaintext_key: 'cGxhaW4=', encrypted_key: 'ZW5j' });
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
    const resp = await service.generateWrappedDataKey({ wrappingKeyId: 'wk', keyAlgorithm: 'AES256' as never, keySize: 256 });
    const { url, body } = posted(mockClient);
    expect(url.endsWith('/v1/kms/data-keys/wrapped')).toBe(true);
    expect(body).toEqual({ wrapping_key_id: 'wk', key_algorithm: 'AES256', key_size: 256 });
    expect(resp.data?.wrappingKeyId).toBe('wk');
    expect(resp.data?.wrappedKey).toBe('d3JhcA==');
  });

  it('generateWrappedDataKey reports no wrapping algorithm the server did not return', async () => {
    answer(mockClient, 'post', { wrapping_key_id: 'wk', wrapped_key: 'd3JhcA==' });
    const resp = await service.generateWrappedDataKey({ wrappingKeyId: 'wk' });
    expect(resp.success).toBe(true);
    expect(resp.data !== undefined && 'wrappingAlgorithm' in resp.data).toBe(false);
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

  it('passes a refusal through unchanged', async () => {
    vi.mocked(mockClient.post).mockResolvedValue({ success: false, error: { code: 'x', message: 'no kms' } } as never);
    const resp = await service.hash({ data: 'aA==', algorithm: 'SHA256' as never });
    expect(resp.success).toBe(false);
    expect(resp.data).toBeUndefined();
  });

  it('getKeyVersions gets /v1/kms/keys/<keyId>/versions and maps the versions to epoch seconds', async () => {
    answer(mockClient, 'get', {
      versions: [
        {
          version: 2,
          status: 'DISABLED',
          algorithm: 'AES-256-GCM',
          created_at: '2026-01-02T03:04:05Z',
          disabled_at: '2026-01-02T03:04:05Z',
        },
        {
          version: 1,
          status: 'ENABLED',
          algorithm: 'AES-256-GCM',
          created_at: '2026-01-02T03:04:05Z',
          disabled_at: '0001-01-01T00:00:00Z',
        },
      ],
    });
    const resp = await service.getKeyVersions({ keyId: 'my key' });
    const url = String(vi.mocked(mockClient.get).mock.calls[0]?.[0]);
    expect(url.split('?')[0]?.endsWith('/v1/kms/keys/my%20key/versions')).toBe(true);
    expect(resp.data?.keyId).toBe('my key');
    expect(resp.data?.hasMore).toBe(false);
    expect(resp.data?.versions[0]).toEqual({
      version: 2,
      status: 'DISABLED',
      algorithm: 'AES_256',
      createdAt: 1767323045,
      disabledAt: 1767323045,
    });
    expect(resp.data?.versions[1]).toEqual({
      version: 1,
      status: 'ENABLED',
      algorithm: 'AES_256',
      createdAt: 1767323045,
    });
  });

  it('getKeyVersions maps the server algorithm and status spellings into the SDK types', async () => {
    const algorithms: Array<[string, string]> = [
      ['AES-256-GCM', 'AES_256'],
      ['RSA-2048', 'RSA_2048'],
      ['RSA-4096', 'RSA_4096'],
      ['ECDSA-P256', 'ECDSA_P256'],
      ['ECDSA-P384', 'ECDSA_P384'],
      ['ED25519', 'ED25519'],
      ['CHACHA20-POLY1305', 'CHACHA20_POLY1305'],
      ['UNKNOWN', 'UNSPECIFIED'],
      ['X448', 'UNSPECIFIED'],
    ];
    const statuses: Array<[string, string]> = [
      ['ENABLED', 'ENABLED'],
      ['DISABLED', 'DISABLED'],
      ['PENDING_DELETION', 'PENDING_DELETION'],
      ['DELETED', 'DELETED'],
      ['ROTATING', 'ROTATING'],
      ['COMPROMISED', 'COMPROMISED'],
      ['UNKNOWN', 'UNSPECIFIED'],
      ['SOMETHING_ELSE', 'UNSPECIFIED'],
    ];
    answer(mockClient, 'get', {
      versions: [
        ...algorithms.map(([algorithm], i) => ({ version: i + 1, status: 'ENABLED', algorithm })),
        ...statuses.map(([status], i) => ({ version: 100 + i, status, algorithm: 'AES-256-GCM' })),
      ],
    });
    const resp = await service.getKeyVersions({ keyId: 'k1' });
    const versions = resp.data?.versions ?? [];
    expect(versions.slice(0, algorithms.length).map((v) => v.algorithm)).toEqual(algorithms.map(([, want]) => want));
    expect(versions.slice(algorithms.length).map((v) => v.status)).toEqual(statuses.map(([, want]) => want));
  });

  it('getKeyVersions keeps the daemon page: cursor sent, has_more and next_cursor kept', async () => {
    answer(mockClient, 'get', {
      key_id: 'k1',
      versions: [{ version: 2, status: 1, algorithm: 22, created_at: 1700000000 }],
      next_cursor: 'c2',
      has_more: true,
      timestamp: 1700000100,
    });
    const resp = await service.getKeyVersions({ keyId: 'k1', limit: 1, cursor: 'c1' });
    const url = new URL(String(vi.mocked(mockClient.get).mock.calls[0]?.[0]), 'http://x');
    expect(url.searchParams.get('limit')).toBe('1');
    expect(url.searchParams.get('cursor')).toBe('c1');
    expect(resp.success).toBe(true);
    expect(resp.data?.hasMore).toBe(true);
    expect(resp.data?.nextCursor).toBe('c2');
    expect(resp.data?.versions).toEqual([
      { version: 2, status: 'ENABLED', algorithm: 'AES_256', createdAt: 1700000000 },
    ]);
  });

  it('getKeyVersions maps the daemon enum numbers and Unix timestamps', async () => {
    const statuses: Array<[number, string]> = [
      [1, 'ENABLED'],
      [2, 'DISABLED'],
      [3, 'PENDING_DELETION'],
      [4, 'DESTROYED'],
      [5, 'PENDING_IMPORT'],
    ];
    const algorithms: Array<[number, string]> = [
      [1, 'RSA_2048'],
      [2, 'RSA_3072'],
      [3, 'RSA_4096'],
      [4, 'ECDSA_P256'],
      [5, 'ECDSA_P384'],
      [6, 'ECDSA_P521'],
      [7, 'ED25519'],
      [8, 'DILITHIUM2'],
      [9, 'DILITHIUM3'],
      [10, 'DILITHIUM5'],
      [20, 'AES_128'],
      [21, 'AES_192'],
      [22, 'AES_256'],
      [23, 'CHACHA20_POLY1305'],
      [30, 'HMAC_SHA256'],
      [31, 'HMAC_SHA384'],
      [32, 'HMAC_SHA512'],
    ];
    answer(mockClient, 'get', {
      key_id: 'k1',
      versions: [
        ...statuses.map(([status], i) => ({ version: i + 1, status, algorithm: 22, created_at: 1700000000 })),
        ...algorithms.map(([algorithm], i) => ({ version: i + 10, status: 1, algorithm, created_at: 1700000000 })),
        { version: 99, status: 2, algorithm: 22, created_at: 1700000000, disabled_at: 1700000500 },
      ],
      has_more: false,
      timestamp: 1700000100,
    });
    const resp = await service.getKeyVersions({ keyId: 'k1' });
    const versions = resp.data?.versions ?? [];
    expect(versions.slice(0, statuses.length).map((v) => v.status)).toEqual(statuses.map(([, want]) => want));
    expect(versions.slice(statuses.length, statuses.length + algorithms.length).map((v) => v.algorithm)).toEqual(
      algorithms.map(([, want]) => want),
    );
    expect(versions[0]?.createdAt).toBe(1700000000);
    expect(versions[versions.length - 1]?.disabledAt).toBe(1700000500);
    expect(resp.data?.hasMore).toBe(false);
  });

  it('getKeyVersions passes a refusal through unchanged', async () => {
    vi.mocked(mockClient.get).mockResolvedValue({ success: false, error: { code: 'x', message: 'no such key' } } as never);
    const resp = await service.getKeyVersions({ keyId: 'k1' });
    expect(resp.success).toBe(false);
    expect(resp.error?.message).toBe('no such key');
    expect(resp.data).toBeUndefined();
  });
});

describe('KMSService updateKeyStatus wire shape', () => {
  let service: KMSService;
  let mockClient: ApiClient;

  beforeEach(() => {
    mockClient = createMockApiClient();
    vi.mocked(mockClient.put).mockResolvedValue({
      success: true,
      data: { key_id: 'app key', version: 2, status: 'DISABLED' },
    } as never);
    service = new KMSService(mockClient);
  });

  it('PUTs status and version to /keys/{name}/status, the route the server serves', async () => {
    const resp = await service.updateKeyStatus({ keyId: 'app key', version: 2, status: 'DISABLED' });
    expect(mockClient.patch).not.toHaveBeenCalled();
    const call = vi.mocked(mockClient.put).mock.calls[0];
    expect(String(call?.[0]).endsWith('/v1/kms/keys/app%20key/status')).toBe(true);
    expect(call?.[1]).toEqual({ version: 2, status: 'DISABLED' });
    expect(resp.success).toBe(true);
    expect(resp.data).toMatchObject({
      status: { success: true },
      keyId: 'app key',
      version: 2,
      keyStatus: 'DISABLED',
    });
  });

  it('omits an unset version so the server applies the status to the key', async () => {
    await service.updateKeyStatus({ keyId: 'k', status: 'ENABLED' });
    expect(vi.mocked(mockClient.put).mock.calls[0]?.[1]).toEqual({ status: 'ENABLED' });
  });

  it('maps an unknown status spelling to UNSPECIFIED and passes failures through', async () => {
    vi.mocked(mockClient.put).mockResolvedValueOnce({
      success: true,
      data: { key_id: 'k', version: 1, status: 'UNKNOWN' },
    } as never);
    const first = await service.updateKeyStatus({ keyId: 'k', status: 'ENABLED' });
    expect(first.data?.keyStatus).toBe('UNSPECIFIED');
    vi.mocked(mockClient.put).mockResolvedValueOnce({ success: false, error: { code: 'x', message: 'no such key' } } as never);
    const second = await service.updateKeyStatus({ keyId: 'k', status: 'ENABLED' });
    expect(second.success).toBe(false);
    expect(second.error?.message).toBe('no such key');
  });
});

describe('KMSService local refusals follow throwOnError', () => {
  type Call = (s: KMSService) => Promise<unknown>;
  const cases: Array<[string, Call, string]> = [
    ['an unsupported hash algorithm', (s) => s.hash({ data: 'aGVsbG8=', algorithm: 'MD5' as never }), 'UNSUPPORTED_HASH_ALGORITHM'],
    ['a data-key context', (s) => s.generateDataKey({ keyId: 'k1', context: 'tenant' } as never), 'UNSUPPORTED_CONTEXT'],
    ['a wrapping algorithm', (s) => s.generateWrappedDataKey({ wrappingAlgorithm: 'RSA_OAEP' } as never), 'UNSUPPORTED_WRAPPING_ALGORITHM'],
    ['an HMAC', (s) => s.hmac({ keyId: 'k1', data: 'aGVsbG8=' } as never), 'UNSUPPORTED'],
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
});
