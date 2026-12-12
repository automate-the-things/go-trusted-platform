/**
 * Key Management Service
 *
 * Provides operations for key management and cryptographic operations
 * including key generation, encryption, signing, and HMAC.
 */

import type { ApiClient } from '../client/api-client.js';
import type { Transport } from '../transport/transport.js';
import type { ApiResponse } from '../types/api.js';
import { ApiError } from '../errors/api-error.js';
import { BaseService } from './base-service.js';
import type {
  GenerateKeyRequest,
  ImportKeyRequest,
  ListKeysRequest,
  DeleteKeyRequest,
  RotateKeyRequest,
  UpdateKeyStatusRequest,
  ExportKeyRequest,
  EncryptRequest,
  DecryptRequest,
  SignRequest,
  VerifyRequest,
  HashRequest,
  HMACRequest,
  VerifyHMACRequest,
  GenerateRandomRequest,
  GenerateDataKeyRequest,
  GenerateWrappedDataKeyRequest,
  GetKeyVersionsRequest,
  GenerateKeyResponse,
  ImportKeyResponse,
  GetKeyResponse,
  ListKeysResponse,
  DeleteKeyResponse,
  RotateKeyResponse,
  UpdateKeyStatusResponse,
  ExportKeyResponse,
  GetKeyVersionsResponse,
  EncryptResponse,
  DecryptResponse,
  SignResponse,
  VerifyResponse,
  HashResponse,
  HMACResponse,
  VerifyHMACResponse,
  GenerateRandomResponse,
  GenerateDataKeyResponse,
  GenerateWrappedDataKeyResponse,
  BackendStatusResponse,
  HashAlgorithm,
  KeyStatus,
  KMSKeyAlgorithm,
  KMSStatus,
} from '../types/kms.js';

// The KMS REST handlers (pkg/webservice/v1/rest/kms/types.go) speak
// snake_case and the API client does no case conversion, so the crypto
// helpers below build the server's bodies and map its answers. Bytes fields
// are base64 strings on the wire (Go []byte).
// The webservice replies {hash: name, digest}; the daemon replies
// {algorithm: proto enum number, hash: base64 digest, timestamp}.
interface WireHashResponse {
  hash?: string;
  digest?: string;
  algorithm?: number;
  timestamp?: number;
}

// The proto HashAlgorithm numbers the daemon reads and answers.
const WIRE_HASH_NUMBERS: Readonly<Record<string, number>> = {
  SHA256: 2,
  SHA384: 3,
  SHA512: 4,
};
// The byte length of each digest the /hash route answers.
const DIGEST_BYTES: Readonly<Record<string, number>> = {
  SHA256: 32,
  SHA384: 48,
  SHA512: 64,
};
interface WireGenerateRandomResponse {
  /** The REST listener's field (pkg/webservice/v1/rest/kms). */
  bytes?: string;
  /** The daemon listener's field (pkg/api/rest). */
  random_bytes?: string;
  timestamp?: number;
}
interface WireGenerateDataKeyResponse {
  key_id?: string;
  plaintext_key?: string;
  encrypted_key?: string;
}
interface WireGenerateWrappedDataKeyResponse {
  wrapping_key_id?: string;
  wrapped_key?: string;
}
// PUT /keys/{name}/status answers (rest/kms UpdateKeyStatusResponse).
interface WireUpdateKeyStatusResponse {
  key_id?: string;
  version?: number;
  status?: string;
}

interface WireBackendStatusResponse {
  backend_type?: string;
  status?: string;
  device?: string;
  region?: string;
  key_id?: string;
  pcr_banks?: string[];
  pcr_registers?: number[];
  capabilities?: Record<string, boolean>;
}
// The webservice names status and algorithm and sends RFC 3339 times; the
// daemon (pkg/api/rest handleGetKeyVersions) sends the proto enum numbers
// and Unix seconds.
interface WireKeyVersion {
  version?: number;
  status?: string | number;
  algorithm?: string | number;
  created_at?: string | number;
  disabled_at?: string | number;
}

// The proto KeyStatus numbers the daemon answers (kms.proto).
const WIRE_KEY_STATUS_NUMBERS: ReadonlyMap<number, KeyStatus> = new Map<number, KeyStatus>([
  [1, 'ENABLED'],
  [2, 'DISABLED'],
  [3, 'PENDING_DELETION'],
  [4, 'DESTROYED'],
  [5, 'PENDING_IMPORT'],
]);

// The proto KMSKeyAlgorithm numbers the daemon answers (kms.proto).
const WIRE_KEY_ALGORITHM_NUMBERS: ReadonlyMap<number, KMSKeyAlgorithm> = new Map<number, KMSKeyAlgorithm>([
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
]);

/**
 * The server writes a key version's algorithm and status with the Go KMS
 * SDK's String() spellings; these tables map them into the SDK's types.
 * A spelling not listed (including the server's 'UNKNOWN') maps to 'UNSPECIFIED'.
 */
const WIRE_KEY_ALGORITHM: ReadonlyMap<string, KMSKeyAlgorithm> = new Map<string, KMSKeyAlgorithm>([
  ['AES-256-GCM', 'AES_256'],
  ['RSA-2048', 'RSA_2048'],
  ['RSA-4096', 'RSA_4096'],
  ['ECDSA-P256', 'ECDSA_P256'],
  ['ECDSA-P384', 'ECDSA_P384'],
  ['ED25519', 'ED25519'],
  ['CHACHA20-POLY1305', 'CHACHA20_POLY1305'],
]);

const WIRE_KEY_STATUS: ReadonlyMap<string, KeyStatus> = new Map<string, KeyStatus>([
  ['ENABLED', 'ENABLED'],
  ['DISABLED', 'DISABLED'],
  ['PENDING_DELETION', 'PENDING_DELETION'],
  ['DELETED', 'DELETED'],
  ['ROTATING', 'ROTATING'],
  ['COMPROMISED', 'COMPROMISED'],
]);
// Only the daemon pages: the webservice lists every version at once.
interface WireListKeyVersionsResponse {
  versions?: WireKeyVersion[];
  next_cursor?: string;
  has_more?: boolean;
  timestamp?: number;
}

/** The server's answers carry no operation status; a 2xx answer is a success. */
const OK_STATUS: KMSStatus = { success: true, message: 'ok' };

/** The server's answers carry no timestamp: the time the SDK received it. */
function receivedAt(wire?: number): number {
  // The daemon stamps its replies (Unix seconds); only a reply without a
  // stamp (the webservice listener) is dated by its receipt here.
  if (typeof wire === 'number' && Number.isFinite(wire) && wire > 0) {
    return Math.floor(wire);
  }
  return Math.floor(Date.now() / 1000);
}

/**
 * epochSeconds reads an RFC 3339 time from the wire as unix seconds; a
 * missing or unparsable time, or Go's zero time (0001-01-01T00:00:00Z), is 0.
 */
// base64ByteLength is the number of bytes a standard base64 string decodes
// to, or undefined when it is not standard base64.
function base64ByteLength(s: string): number | undefined {
  if (s.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) {
    return undefined;
  }
  const padding = s.endsWith('==') ? 2 : s.endsWith('=') ? 1 : 0;
  return (s.length / 4) * 3 - padding;
}

function epochSeconds(s?: string | number): number {
  if (s === undefined) {
    return 0;
  }
  if (typeof s === 'number') {
    return Number.isFinite(s) && s > 0 ? Math.floor(s) : 0;
  }
  const ms = Date.parse(s);
  return Number.isFinite(ms) && ms > 0 ? Math.floor(ms / 1000) : 0;
}

/** mapAnswer maps a successful answer's data and passes a refusal through. */
function mapAnswer<W, T>(resp: ApiResponse<W>, map: (wire: W) => T): ApiResponse<T> {
  if (!resp.success || resp.data === undefined) {
    return resp.error === undefined ? { success: resp.success } : { success: resp.success, error: resp.error };
  }
  return { success: true, data: map(resp.data) };
}

/**
 * The hashes the server applies to /hash: its parseHashAlgorithm honours
 * SHA384 and SHA512 and replaces every other name with SHA256.
 */
const DIGEST_HASHES: ReadonlySet<HashAlgorithm> = new Set<HashAlgorithm>(['SHA256', 'SHA384', 'SHA512']);

/**
 * The server answers a hash with the upstream HashAlgorithm.String spelling
 * (SHA-256); the SDK's own spelling is also accepted.
 */
const WIRE_HASH_NAMES: Readonly<Record<string, HashAlgorithm>> = {
  'SHA-256': 'SHA256',
  SHA256: 'SHA256',
  'SHA-384': 'SHA384',
  SHA384: 'SHA384',
  'SHA-512': 'SHA512',
  SHA512: 'SHA512',
};

/**
 * throwsOnError reports whether the client rejects failed answers. Only an
 * ApiClient has that setting; it stays private there, so it is read
 * structurally rather than through a new public accessor.
 */
function throwsOnError(client: unknown): boolean {
  const config = (client as { config?: { throwOnError?: unknown } } | undefined)?.config;
  return config?.throwOnError === true;
}

/** refusal is a failed answer the SDK gives without a request. */
function refusal<T>(code: string, message: string): ApiResponse<T> {
  return { success: false, error: { code, message } };
}

const UNSUPPORTED_CONTEXT = 'UNSUPPORTED_CONTEXT';
const CONTEXT_REFUSAL = 'the server does not bind a data key to a context yet; leave context unset';

/** A data-key context counts as set only when it is a nonempty string. */
function hasContext(context: string | undefined): boolean {
  return typeof context === 'string' && context.length > 0;
}

/**
 * hmacUnsupported refuses an HMAC call before the wire. The pinned KMS
 * backend generates a fresh key for each MAC computation, so a tag it
 * returns never verifies: the SDK fails closed rather than return one as a
 * success (Tenant ruling on PR #2516).
 */
function hmacUnsupported<T>(): ApiResponse<T> {
  return refusal(
    'UNSUPPORTED',
    'the pinned KMS backend cannot verify HMAC tags: it generates a fresh key for each MAC computation',
  );
}

/**
 * Key Management Service class
 *
 * @example
 * ```typescript
 * const client = new PlatformClient({ baseUrl: 'https://api.example.com' });
 *
 * // Generate a key
 * const key = await client.kms.generateKey({
 *   keySpec: { algorithm: 'AES_256', usage: ['ENCRYPT', 'DECRYPT'] },
 *   name: 'my-encryption-key',
 * });
 *
 * // Encrypt data
 * const encrypted = await client.kms.encrypt({
 *   keyId: key.data.key.keyId,
 *   plaintext: btoa('Hello, World!'),
 * });
 *
 * // Decrypt data
 * const decrypted = await client.kms.decrypt({
 *   keyId: key.data.key.keyId,
 *   ciphertext: encrypted.data.ciphertext,
 * });
 * ```
 */
export class KMSService extends BaseService {
  /**
   * Creates a new KMS service instance
   *
   * @param client - The API client to use for requests
   */
  constructor(client: Transport | ApiClient) {
    super(client, '/v1/kms');
  }

  /**
   * refuse answers a failure the SDK finds itself (a refused input or an
   * unusable reply) under the client's error policy: an ApiClient built
   * with throwOnError rejects with an ApiError, as it does for a failed
   * request; any other client gets the failed answer.
   */
  private refuse<T>(code: string, message: string): ApiResponse<T> {
    if (throwsOnError(this.client)) {
      throw ApiError.fromResponse({ code, message });
    }
    return refusal(code, message);
  }

  /** settle is refuse for a failed answer built before the call. */
  private settle<T>(resp: ApiResponse<T>): Promise<ApiResponse<T>> {
    try {
      return Promise.resolve(
        resp.success || resp.error === undefined ? resp : this.refuse<T>(resp.error.code, resp.error.message),
      );
    } catch (err) {
      return Promise.reject(err);
    }
  }

  // =========================================================================
  // Key Management
  // =========================================================================

  /**
   * Generate a new key
   *
   * @param request - Key generation request
   * @returns Generated key handle and metadata
   */
  async generateKey(request: GenerateKeyRequest): Promise<ApiResponse<GenerateKeyResponse>> {
    return this.client.post<GenerateKeyResponse>(this.buildUrl('/keys'), request);
  }

  /**
   * Import an existing key
   *
   * @param request - Key import request with key material
   * @returns Imported key handle and metadata
   */
  async importKey(request: ImportKeyRequest): Promise<ApiResponse<ImportKeyResponse>> {
    return this.client.post<ImportKeyResponse>(this.buildUrl('/keys/import'), request);
  }

  /**
   * Get key by ID
   *
   * @param keyId - Key identifier
   * @param version - Optional specific version
   * @returns Key handle and metadata
   */
  async getKey(keyId: string, version?: number): Promise<ApiResponse<GetKeyResponse>> {
    const url = version !== undefined
      ? this.buildUrl(`/keys/${this.encodePathSegment(keyId)}?version=${version}`)
      : this.buildUrl(`/keys/${this.encodePathSegment(keyId)}`);
    return this.client.get<GetKeyResponse>(url);
  }

  /**
   * List all keys
   *
   * @param options - List options with filtering
   * @returns List of key handles
   */
  async listKeys(options?: ListKeysRequest): Promise<ApiResponse<ListKeysResponse>> {
    return this.client.get<ListKeysResponse>(this.buildUrl('/keys', {
      limit: options?.limit,
      filters: options?.filter,
    }));
  }

  /**
   * Delete a key
   *
   * @param request - Delete request with key ID
   * @returns Deletion result
   */
  async deleteKey(request: DeleteKeyRequest): Promise<ApiResponse<DeleteKeyResponse>> {
    const url = this.buildUrl(`/keys/${this.encodePathSegment(request.keyId)}`, {
      filters: {
        pendingWindowDays: request.pendingWindowDays?.toString(),
        force: request.force?.toString(),
      },
    });
    return this.client.delete<DeleteKeyResponse>(url);
  }

  /**
   * Rotate a key (create new version)
   *
   * @param request - Rotation request
   * @returns New key version
   */
  async rotateKey(request: RotateKeyRequest): Promise<ApiResponse<RotateKeyResponse>> {
    return this.client.post<RotateKeyResponse>(
      this.buildUrl(`/keys/${this.encodePathSegment(request.keyId)}/rotate`),
      { retainOldVersion: request.retainOldVersion }
    );
  }

  /**
   * Update key status (enable/disable)
   *
   * @param request - Status update request
   * @returns Updated key status
   */
  async updateKeyStatus(request: UpdateKeyStatusRequest): Promise<ApiResponse<UpdateKeyStatusResponse>> {
    const resp = await this.client.put<WireUpdateKeyStatusResponse>(
      this.buildUrl(`/keys/${this.encodePathSegment(request.keyId)}/status`),
      {
        ...(request.version !== undefined && { version: request.version }),
        status: request.status,
      }
    );
    return mapAnswer(resp, (w) => ({
      status: OK_STATUS,
      keyId: w.key_id ?? request.keyId,
      version: w.version ?? 0,
      keyStatus: WIRE_KEY_STATUS.get(w.status ?? '') ?? 'UNSPECIFIED',
      timestamp: receivedAt(),
    }));
  }

  /**
   * Export a key (if exportable)
   *
   * @param request - Export request with wrapping options
   * @returns Wrapped key material
   */
  async exportKey(request: ExportKeyRequest): Promise<ApiResponse<ExportKeyResponse>> {
    return this.client.post<ExportKeyResponse>(
      this.buildUrl(`/keys/${this.encodePathSegment(request.keyId)}/export`),
      {
        wrappingKeyId: request.wrappingKeyId,
        wrappingAlgorithm: request.wrappingAlgorithm,
        format: request.format,
        version: request.version,
      }
    );
  }

  /**
   * Get key versions, GET /keys/{name}/versions
   *
   * The server answers every version at once with RFC 3339 times; they are
   * mapped to unix seconds, and a version never disabled has no disabledAt.
   *
   * @param request - Request with key ID and pagination
   * @returns List of key versions
   */
  async getKeyVersions(request: GetKeyVersionsRequest): Promise<ApiResponse<GetKeyVersionsResponse>> {
    const resp = await this.client.get<WireListKeyVersionsResponse>(
      this.buildUrl(`/keys/${this.encodePathSegment(request.keyId)}/versions`, {
        limit: request.limit,
        filters: { cursor: request.cursor },
      })
    );
    return mapAnswer(resp, (w) => ({
      keyId: request.keyId,
      versions: (w.versions ?? []).map((v) => {
        const disabledAt = epochSeconds(v.disabled_at);
        const status =
          typeof v.status === 'number' ? WIRE_KEY_STATUS_NUMBERS.get(v.status) : WIRE_KEY_STATUS.get(v.status ?? '');
        const algorithm =
          typeof v.algorithm === 'number'
            ? WIRE_KEY_ALGORITHM_NUMBERS.get(v.algorithm)
            : WIRE_KEY_ALGORITHM.get(v.algorithm ?? '');
        return {
          version: v.version ?? 0,
          status: status ?? 'UNSPECIFIED',
          algorithm: algorithm ?? 'UNSPECIFIED',
          createdAt: epochSeconds(v.created_at),
          ...(disabledAt > 0 && { disabledAt }),
        };
      }),
      ...(w.next_cursor ? { nextCursor: w.next_cursor } : {}),
      hasMore: w.has_more === true,
      timestamp: receivedAt(w.timestamp),
    }));
  }

  // =========================================================================
  // Cryptographic Operations
  // =========================================================================

  /**
   * Encrypt plaintext
   *
   * @param request - Encryption request
   * @returns Ciphertext
   */
  async encrypt(request: EncryptRequest): Promise<ApiResponse<EncryptResponse>> {
    return this.client.post<EncryptResponse>(this.buildUrl('/encrypt'), request);
  }

  /**
   * Decrypt ciphertext
   *
   * @param request - Decryption request
   * @returns Plaintext
   */
  async decrypt(request: DecryptRequest): Promise<ApiResponse<DecryptResponse>> {
    return this.client.post<DecryptResponse>(this.buildUrl('/decrypt'), request);
  }

  /**
   * Sign a message
   *
   * @param request - Signing request
   * @returns Signature
   */
  async sign(request: SignRequest): Promise<ApiResponse<SignResponse>> {
    return this.client.post<SignResponse>(this.buildUrl('/sign'), request);
  }

  /**
   * Verify a signature
   *
   * @param request - Verification request
   * @returns Verification result
   */
  async verify(request: VerifyRequest): Promise<ApiResponse<VerifyResponse>> {
    return this.client.post<VerifyResponse>(this.buildUrl('/verify'), request);
  }

  /**
   * Compute hash
   *
   * @param request - Hash request
   * @returns Hash value
   */
  async hash(input: HashRequest): Promise<ApiResponse<HashResponse>> {
    // Both listeners resolve an unspecified algorithm to their SHA256 default
    // (the Go REST SDK's HashUnspecifiedLeavesServerDefault), so the sentinel
    // is sent and reported as SHA256.
    const request: HashRequest =
      input.algorithm === 'UNSPECIFIED' ? { ...input, algorithm: 'SHA256' } : input;
    // The server hashes every other name with SHA256, so it is refused here.
    if (!DIGEST_HASHES.has(request.algorithm)) {
      return this.refuse(
        'UNSUPPORTED_HASH_ALGORITHM',
        `the server hashes only with SHA256, SHA384 or SHA512, not ${request.algorithm}`,
      );
    }
    // Both listeners serve this route (sdk/go/transport/rest/kms_mac.go): the
    // webservice reads the name in hash, the daemon the number in algorithm.
    const resp = await this.client.post<WireHashResponse>(this.buildUrl('/hash'), {
      data: request.data,
      hash: request.algorithm,
      algorithm: WIRE_HASH_NUMBERS[request.algorithm],
    });
    let algorithm: HashAlgorithm = request.algorithm;
    let digest = '';
    if (resp.success && resp.data) {
      const w = resp.data;
      let named: HashAlgorithm | undefined;
      if (w.digest !== undefined) {
        named = w.hash === undefined ? request.algorithm : WIRE_HASH_NAMES[w.hash];
        if (named === undefined) {
          return this.refuse('UNEXPECTED_HASH_ALGORITHM', `the server answered an unknown hash algorithm ${w.hash}`);
        }
        digest = w.digest;
      } else if (typeof w.algorithm === 'number') {
        named = Object.keys(WIRE_HASH_NUMBERS).find((k) => WIRE_HASH_NUMBERS[k] === w.algorithm) as
          | HashAlgorithm
          | undefined;
        if (named === undefined) {
          return this.refuse('UNEXPECTED_HASH_ALGORITHM', `the server answered an unknown hash algorithm ${w.algorithm}`);
        }
        digest = w.hash ?? '';
      } else {
        return this.refuse('UNEXPECTED_HASH_ALGORITHM', 'the server hash reply carries neither digest nor algorithm');
      }
      if (named !== request.algorithm) {
        return this.refuse(
          'UNEXPECTED_HASH_ALGORITHM',
          `the server answered a ${named} digest for a ${request.algorithm} request`,
        );
      }
      if (base64ByteLength(digest) !== DIGEST_BYTES[named]) {
        return this.refuse(
          'MALFORMED_DIGEST',
          `the server answered no base64 ${named} digest of ${DIGEST_BYTES[named]} bytes`,
        );
      }
      algorithm = named;
    }
    return mapAnswer(resp, (w) => ({
      status: OK_STATUS,
      algorithm,
      hash: digest,
      timestamp: receivedAt(w.timestamp),
    }));
  }

  /**
   * Compute HMAC with a named KMS key (POST /hmac/{name})
   *
   * @param request - HMAC request
   * @returns HMAC value
   */
  hmac(_request: HMACRequest): Promise<ApiResponse<HMACResponse>> {
    return this.settle(hmacUnsupported<HMACResponse>());
  }

  /**
   * Verify HMAC with a named KMS key (POST /hmac/{name}/verify)
   *
   * @param request - HMAC verification request
   * @returns Verification result
   */
  verifyHMAC(_request: VerifyHMACRequest): Promise<ApiResponse<VerifyHMACResponse>> {
    return this.settle(hmacUnsupported<VerifyHMACResponse>());
  }

  // =========================================================================
  // Key Generation Helpers
  // =========================================================================

  /**
   * Generate random bytes
   *
   * @param request - Random generation request
   * @returns Random bytes
   */
  async generateRandom(request: GenerateRandomRequest): Promise<ApiResponse<GenerateRandomResponse>> {
    const resp = await this.client.post<WireGenerateRandomResponse>(this.buildUrl('/random'), {
      num_bytes: request.numBytes,
    });
    if (resp.success && resp.data !== undefined) {
      const drawn = resp.data.bytes ?? resp.data.random_bytes;
      if (drawn === undefined) {
        return this.refuse('MISSING_RANDOM_BYTES', 'the server answered no random bytes');
      }
      // A draw shorter than asked would carry less entropy than the caller
      // counts on, so only exactly request.numBytes bytes are a success.
      const got = base64ByteLength(drawn);
      if (got !== request.numBytes) {
        return this.refuse(
          'SHORT_RANDOM_BYTES',
          got === undefined
            ? 'the server answered random bytes that are not base64'
            : `the server answered ${got} random bytes for ${request.numBytes} asked`,
        );
      }
    }
    return mapAnswer(resp, (w) => ({
      status: OK_STATUS,
      randomBytes: w.bytes ?? w.random_bytes ?? '',
      timestamp: receivedAt(w.timestamp),
    }));
  }

  /**
   * Generate a data key (plaintext + encrypted), POST /data-keys
   *
   * @param request - Data key generation request
   * @returns Plaintext and encrypted data key
   */
  async generateDataKey(request: GenerateDataKeyRequest): Promise<ApiResponse<GenerateDataKeyResponse>> {
    if (hasContext(request.context)) {
      return this.refuse(UNSUPPORTED_CONTEXT, CONTEXT_REFUSAL);
    }
    const body: Record<string, unknown> = { key_id: request.keyId };
    if (request.algorithm !== undefined) {
      body.algorithm = request.algorithm;
    }
    if (request.keySize !== undefined) {
      body.key_size = request.keySize;
    }
    const resp = await this.client.post<WireGenerateDataKeyResponse>(this.buildUrl('/data-keys'), body);
    // A plaintext key without its wrapped copy cannot be recovered later,
    // so an answer missing either key is no data key at all.
    if (resp.success && resp.data !== undefined && (!resp.data.plaintext_key || !resp.data.encrypted_key)) {
      return this.refuse('MISSING_DATA_KEY', 'the server answered no plaintext or no encrypted data key');
    }
    return mapAnswer(resp, (w) => ({
      status: OK_STATUS,
      plaintextKey: w.plaintext_key ?? '',
      encryptedKey: w.encrypted_key ?? '',
      keyId: w.key_id ?? request.keyId,
      timestamp: receivedAt(),
    }));
  }

  /**
   * Generate a wrapped data key (encrypted only), POST /data-keys/wrapped
   *
   * The server takes no wrapping algorithm: a request naming one is refused
   * without a call, and the response reports none.
   *
   * @param request - Wrapped data key generation request
   * @returns Wrapped data key
   */
  async generateWrappedDataKey(request: GenerateWrappedDataKeyRequest): Promise<ApiResponse<GenerateWrappedDataKeyResponse>> {
    if (request.wrappingAlgorithm !== undefined) {
      return this.refuse(
        'UNSUPPORTED_WRAPPING_ALGORITHM',
        'the server takes no wrapping algorithm; leave wrappingAlgorithm unset',
      );
    }
    if (hasContext(request.context)) {
      return this.refuse(UNSUPPORTED_CONTEXT, CONTEXT_REFUSAL);
    }
    const body: Record<string, unknown> = { wrapping_key_id: request.wrappingKeyId };
    if (request.keyAlgorithm !== undefined) {
      body.key_algorithm = request.keyAlgorithm;
    }
    if (request.keySize !== undefined) {
      body.key_size = request.keySize;
    }
    const resp = await this.client.post<WireGenerateWrappedDataKeyResponse>(
      this.buildUrl('/data-keys/wrapped'),
      body,
    );
    if (resp.success && resp.data !== undefined && !resp.data.wrapped_key) {
      return this.refuse('MISSING_WRAPPED_KEY', 'the server answered no wrapped data key');
    }
    return mapAnswer(resp, (w) => ({
      status: OK_STATUS,
      wrappedKey: w.wrapped_key ?? '',
      wrappingKeyId: w.wrapping_key_id ?? request.wrappingKeyId,
      timestamp: receivedAt(),
    }));
  }

  // =========================================================================
  // Backend Operations
  // =========================================================================

  /**
   * Get backend status
   *
   * @returns Backend status information
   */
  async getBackendStatus(): Promise<ApiResponse<BackendStatusResponse>> {
    const resp = await this.client.get<WireBackendStatusResponse>(this.buildUrl('/backend/status'));
    return mapAnswer(resp, (w) => ({
      status: OK_STATUS,
      backendType: w.backend_type ?? '',
      backendStatus: w.status ?? '',
      ...(w.device !== undefined && { device: w.device }),
      ...(w.region !== undefined && { region: w.region }),
      ...(w.key_id !== undefined && { keyId: w.key_id }),
      ...(w.pcr_banks !== undefined && { pcrBanks: w.pcr_banks }),
      ...(w.pcr_registers !== undefined && { pcrRegisters: w.pcr_registers }),
      ...(w.capabilities !== undefined && { capabilities: w.capabilities }),
      timestamp: receivedAt(),
    }));
  }
}
