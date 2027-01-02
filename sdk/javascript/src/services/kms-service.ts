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
  KeyStatus,
  UpdateKeyStatusRequest,
  ExportKeyRequest,
  EncryptRequest,
  DecryptRequest,
  RewrapRequest,
  BatchEncryptRequest,
  BatchDecryptRequest,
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
  RewrapResponse,
  BatchEncryptResult,
  BatchEncryptResponse,
  BatchDecryptResult,
  BatchDecryptResponse,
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

/**
 * The server's answers carry no operation status; a 2xx answer is a success.
 * Each response gets its own status object: KMSStatus is writable, so a
 * shared one would let a caller's change to one result reach every other.
 */
function okStatus(): KMSStatus {
  return { success: true, message: 'ok' };
}

/** The server's answers carry no timestamp: the time the SDK received it. */
function receivedAt(wire?: number): number {
  // The daemon stamps its replies (Unix seconds); only a reply without a
  // stamp (the webservice listener) is dated by its receipt here.
  if (typeof wire === 'number' && Number.isFinite(wire) && wire > 0) {
    return Math.floor(wire);
  }
  return Math.floor(Date.now() / 1000);
}

// base64ByteLength is the number of bytes a standard base64 string decodes
// to, or undefined when it is not standard base64.
/** The plaintext data key the /data-keys route mints is AES-256: 32 bytes. */
const DATA_KEY_BYTES = 32;

function isRecord(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object';
}

/** A wrapped key copy is usable only when it decodes to nonempty bytes. */
function isWrappedKey(s: string): boolean {
  const n = base64ByteLength(s);
  return n !== undefined && n > 0;
}

/** A key version is a whole number a double holds exactly, zero or above. */
function isKeyVersion(v: unknown): v is number {
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
}

function base64ByteLength(s: string): number | undefined {
  if (s.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) {
    return undefined;
  }
  const padding = s.endsWith('==') ? 2 : s.endsWith('=') ? 1 : 0;
  return (s.length / 4) * 3 - padding;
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

/**
 * HMAC_KNOWN_BROKEN is the default of the HMAC gate. The server this SDK
 * ships with pins go-quicbaas v0.12.0-alpha, which keys each HMAC with a
 * fresh random data key (go-quicbaas#1782): no tag it computes ever
 * verifies. It turns false with the pin bump that fixes it (#2735).
 */
const HMAC_KNOWN_BROKEN = true;

/**
 * A data-key size the caller names must be a whole number of bits: NaN and
 * Infinity serialize as null, which the server reads as 0 (its default), so
 * a bad size would mint a default key instead of failing. 0 and an omitted
 * size both ask for the server's default.
 */
function invalidKeySize(keySize: unknown): boolean {
  return keySize !== undefined && !(typeof keySize === 'number' && Number.isSafeInteger(keySize) && keySize >= 0);
}

const INVALID_KEY_SIZE = 'INVALID_KEY_SIZE';
const KEY_SIZE_REFUSAL = 'keySize must be a non-negative integer number of bits; leave it unset or 0 for the server default';

/** refusal is a failed answer the SDK gives without a request. */
function refusal<T>(code: string, message: string): ApiResponse<T> {
  return { success: false, error: { code, message } };
}

const UNSUPPORTED_CONTEXT = 'UNSUPPORTED_CONTEXT';
const CONTEXT_REFUSAL = 'the server does not bind a data key to a context yet; leave context unset';

/**
 * A data-key context is unset only when it is undefined or the empty string
 * (the documented unset cases). Any other value, a nonempty string or a
 * non-string a plain JavaScript caller passes (a Uint8Array, a Buffer), is
 * a context the server would not bind, so it is refused, never dropped.
 */
function hasContext(context: unknown): boolean {
  return context !== undefined && context !== '';
}

/**
 * Makes the first call, and the second when the first answers 404. The two
 * listeners serve encrypt and decrypt on different routes: the daemon
 * (pkg/api/rest) reads the key from key_id at /encrypt and /decrypt, the
 * webservice (pkg/webservice/v1/rest/kms) routes only /encrypt/{name} and
 * /decrypt/{name}. A 404 means nothing ran, so the second call is never a
 * replay. When both answer 404, or there is no second call, the first answer
 * stands. A client built with throwOnError throws its 404 instead.
 */
async function firstServed<W>(
  first: () => Promise<ApiResponse<W>>,
  second: (() => Promise<ApiResponse<W>>) | undefined,
): Promise<ApiResponse<W>> {
  let firstAnswer: () => ApiResponse<W>;
  try {
    const reply = await first();
    if (reply.success || reply.error?.status !== 404) {
      return reply;
    }
    firstAnswer = () => reply;
  } catch (err) {
    if (!isNotFound(err)) {
      throw err;
    }
    firstAnswer = () => {
      throw err;
    };
  }
  if (second === undefined) {
    return firstAnswer();
  }
  try {
    const reply = await second();
    return !reply.success && reply.error?.status === 404 ? firstAnswer() : reply;
  } catch (err) {
    return isNotFound(err) ? firstAnswer() : Promise.reject(err);
  }
}

function isNotFound(err: unknown): boolean {
  return isRecord(err) && err.status === 404;
}

/**
 * The encrypt answer: the daemon listener names the version key_version and
 * stamps the answer, the webservice names it version and sends no nonce.
 */
interface WireEncryptResponse {
  key_id?: string;
  key_version?: number;
  version?: number;
  ciphertext?: string;
  nonce?: string;
  timestamp?: number;
}

/** The decrypt answer; the webservice sends the plaintext alone. */
interface WireDecryptResponse {
  key_id?: string;
  key_version?: number;
  plaintext?: string;
  timestamp?: number;
}

/** The rewrap answer; the webservice and daemon listeners share its shape. */
interface WireRewrapResponse {
  source_key_id?: string;
  source_key_version?: number;
  dest_key_version?: number;
  ciphertext?: string;
  nonce?: string;
  timestamp?: number;
}

/** The batch answers; the webservice and daemon listeners share their shape. */
interface WireBatchResponse {
  key_id?: string;
  key_version?: number;
  results?: unknown;
  timestamp?: number;
}

/**
 * batchResults reads the results of a batch answer, one for each item in the
 * order of the request, or undefined when they cannot be attributed to the
 * items. An item without an id has none on its result either.
 */
function batchResults(
  data: unknown,
  items: readonly { itemId?: string }[],
): Record<string, unknown>[] | undefined {
  const results: unknown = isRecord(data) ? data.results : undefined;
  if (!Array.isArray(results) || results.length !== items.length) {
    return undefined;
  }
  const read: Record<string, unknown>[] = [];
  for (const [i, result] of (results as unknown[]).entries()) {
    if (!isRecord(result) || (result.item_id ?? '') !== (items[i]?.itemId ?? '')) {
      return undefined;
    }
    if (result.error !== undefined && typeof result.error !== 'string') {
      return undefined;
    }
    read.push(result);
  }
  return read;
}

const MALFORMED_BATCH = 'the server answered no result for each item of the batch';

/** HMAC answers of the webservice listener (pkg/webservice/v1/rest/kms/types.go). */
interface WireHMACResponse {
  key_id?: string;
  hmac?: string;
}
interface WireVerifyHMACResponse {
  valid?: unknown;
}

/**
 * malformedBackendField names the first optional backend status field that
 * is present with a type other than its wire type (types.go
 * BackendStatusResponse), or undefined when every present field is well typed.
 */
function malformedBackendField(w: Record<string, unknown>): string | undefined {
  for (const name of ['device', 'region', 'key_id'] as const) {
    if (w[name] !== undefined && typeof w[name] !== 'string') {
      return name;
    }
  }
  const banks = w.pcr_banks;
  if (banks !== undefined && !(Array.isArray(banks) && banks.every((b) => typeof b === 'string'))) {
    return 'pcr_banks';
  }
  const registers = w.pcr_registers;
  if (registers !== undefined && !(Array.isArray(registers) && registers.every((r) => Number.isInteger(r)))) {
    return 'pcr_registers';
  }
  const caps = w.capabilities;
  if (
    caps !== undefined &&
    !(isRecord(caps) && !Array.isArray(caps) && Object.values(caps).every((v) => typeof v === 'boolean'))
  ) {
    return 'capabilities';
  }
  return undefined;
}

/** The HMAC routes take the hash by name; unset or UNSPECIFIED is SHA256. */
function hmacHash(alg: HashAlgorithm | undefined): HashAlgorithm {
  return alg === undefined || alg === 'UNSPECIFIED' ? 'SHA256' : alg;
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
  constructor(client: Transport | ApiClient, options: { hmacKnownBroken?: boolean } = {}) {
    super(client, '/v1/kms');
    this.hmacKnownBroken = options.hmacKnownBroken ?? HMAC_KNOWN_BROKEN;
  }

  /**
   * hmacKnownBroken gates HMAC computation on the known-broken backend: when
   * set, hmac() refuses with HMAC_UNAVAILABLE and sends nothing. A client of
   * a server whose go-quicbaas computes verifiable tags passes
   * `{ hmacKnownBroken: false }`; hmac() and verifyHMAC() are then one
   * independent request each.
   */
  private readonly hmacKnownBroken: boolean;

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
    const resp = await this.client.put<{ key_id: string; version: number; status: KeyStatus }>(
      this.buildUrl(`/keys/${this.encodePathSegment(request.keyId)}/status`),
      { version: request.version, status: request.status }
    );
    return mapAnswer(resp, (wire) => ({
      status: okStatus(),
      keyId: wire.key_id,
      version: wire.version,
      keyStatus: wire.status,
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
   * Get key versions
   *
   * @param request - Request with key ID and pagination
   * @returns List of key versions
   */
  async getKeyVersions(request: GetKeyVersionsRequest): Promise<ApiResponse<GetKeyVersionsResponse>> {
    return this.client.get<GetKeyVersionsResponse>(
      this.buildUrl(`/keys/${this.encodePathSegment(request.keyId)}/versions`, {
        limit: request.limit,
      })
    );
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
    const { keyId } = request;
    const body = {
      plaintext: request.plaintext,
      ...(request.context ? { context: request.context } : {}),
      ...(request.nonce ? { nonce: request.nonce } : {}),
    };
    const resp = await firstServed(
      () => this.client.post<WireEncryptResponse>(this.buildUrl('/encrypt'), { key_id: keyId, ...body }),
      // The webservice route reads no nonce, so a request naming one is not sent there.
      keyId && !request.nonce
        ? () => this.client.post<WireEncryptResponse>(this.buildUrl(`/encrypt/${this.encodePathSegment(keyId)}`), body)
        : undefined,
    );
    if (resp.success) {
      const w: Record<string, unknown> = isRecord(resp.data) ? resp.data : {};
      if (typeof w.ciphertext !== 'string' || !isWrappedKey(w.ciphertext)) {
        return this.refuse('MALFORMED_CIPHERTEXT', 'the server answered no base64 ciphertext');
      }
      if (!isKeyVersion(w.key_version ?? w.version)) {
        return this.refuse('MALFORMED_KEY_VERSION', 'the server answered no usable key version');
      }
      // Without a nonce it names, the caller cannot open the ciphertext.
      if (w.nonce !== undefined && (typeof w.nonce !== 'string' || !isWrappedKey(w.nonce))) {
        return this.refuse('MALFORMED_NONCE', 'the server answered a nonce that is not base64');
      }
    }
    return mapAnswer(resp, (w) => ({
      status: okStatus(),
      keyId: w.key_id ?? request.keyId,
      keyVersion: w.key_version ?? w.version ?? 0,
      ciphertext: w.ciphertext ?? '',
      ...(w.nonce ? { nonce: w.nonce } : {}),
      timestamp: receivedAt(w.timestamp),
    }));
  }

  /**
   * Decrypt ciphertext
   *
   * @param request - Decryption request
   * @returns Plaintext
   */
  async decrypt(request: DecryptRequest): Promise<ApiResponse<DecryptResponse>> {
    // A version a double cannot hold exactly would name another version.
    if (request.keyVersion !== undefined && !isKeyVersion(request.keyVersion)) {
      return this.refuse('INVALID_KEY_VERSION', 'keyVersion must be a whole number from 0 to 2^53 - 1');
    }
    const { keyId } = request;
    const body = {
      ciphertext: request.ciphertext,
      ...(request.context ? { context: request.context } : {}),
      ...(request.nonce ? { nonce: request.nonce } : {}),
      // 0 names the current version, as an unset one does.
      ...(request.keyVersion ? { key_version: request.keyVersion } : {}),
    };
    const resp = await firstServed(
      () => this.client.post<WireDecryptResponse>(this.buildUrl('/decrypt'), { key_id: keyId, ...body }),
      // The webservice route reads no nonce and takes no key version, so a
      // request naming one is not sent there.
      keyId && !request.nonce && !request.keyVersion
        ? () => this.client.post<WireDecryptResponse>(this.buildUrl(`/decrypt/${this.encodePathSegment(keyId)}`), body)
        : undefined,
    );
    if (resp.success) {
      const w: Record<string, unknown> = isRecord(resp.data) ? resp.data : {};
      // An empty plaintext is a valid one; an answer without any is not.
      if (typeof w.plaintext !== 'string' || base64ByteLength(w.plaintext) === undefined) {
        return this.refuse('MALFORMED_PLAINTEXT', 'the server answered no base64 plaintext');
      }
      if (w.key_version !== undefined && !isKeyVersion(w.key_version)) {
        return this.refuse('MALFORMED_KEY_VERSION', 'the server answered no usable key version');
      }
    }
    return mapAnswer(resp, (w) => ({
      status: okStatus(),
      keyId: w.key_id ?? request.keyId,
      // The webservice does not name the version it used: 0.
      keyVersion: w.key_version ?? 0,
      plaintext: w.plaintext ?? '',
      timestamp: receivedAt(w.timestamp),
    }));
  }

  /**
   * Move a ciphertext to the newest version of its key without decrypting it
   * here (POST /rewrap)
   *
   * @param keyId - Key the ciphertext was made with
   * @param request - Rewrap request
   * @returns New ciphertext and both key versions
   */
  async rewrap(keyId: string, request: RewrapRequest): Promise<ApiResponse<RewrapResponse>> {
    const body: Record<string, unknown> = {
      source_key_id: keyId,
      destination_key_id: keyId,
      ciphertext: request.ciphertext,
    };
    if (request.context) {
      body.source_context = request.context;
    }
    if (request.nonce) {
      body.source_nonce = request.nonce;
    }
    const resp = await this.client.post<WireRewrapResponse>(this.buildUrl('/rewrap'), body);
    const wire: Record<string, unknown> = isRecord(resp.data) ? resp.data : {};
    const { ciphertext, source_key_version: sourceKeyVersion, dest_key_version: destKeyVersion, nonce } = wire;
    if (resp.success) {
      // A caller replaces the stored ciphertext with this one, so an answer
      // without a usable ciphertext is no success.
      if (typeof ciphertext !== 'string' || !isWrappedKey(ciphertext)) {
        return this.refuse('MALFORMED_CIPHERTEXT', 'the server answered no base64 ciphertext');
      }
      if (!isKeyVersion(sourceKeyVersion) || !isKeyVersion(destKeyVersion)) {
        return this.refuse('MALFORMED_KEY_VERSION', 'the server answered no usable source and destination key versions');
      }
      // An answer without a nonce has none; one that names a nonce must name
      // a usable one, or the caller cannot open the new ciphertext.
      if (nonce !== undefined && (typeof nonce !== 'string' || !isWrappedKey(nonce))) {
        return this.refuse('MALFORMED_NONCE', 'the server answered a nonce that is not base64');
      }
    }
    return mapAnswer(resp, (w) => ({
      status: okStatus(),
      keyId: w.source_key_id ?? keyId,
      sourceKeyVersion: w.source_key_version ?? 0,
      destKeyVersion: w.dest_key_version ?? 0,
      ciphertext: w.ciphertext ?? '',
      ...(w.nonce ? { nonce: w.nonce } : {}),
      timestamp: receivedAt(w.timestamp),
    }));
  }

  /**
   * Encrypt 1 to 100 items under one key in one request (POST /batch-encrypt)
   *
   * An item that fails does not fail the batch: its result carries an error.
   *
   * @param request - Key and items
   * @returns One result for each item, in the order of the request
   */
  async batchEncrypt(request: BatchEncryptRequest): Promise<ApiResponse<BatchEncryptResponse>> {
    const resp = await this.client.post<WireBatchResponse>(this.buildUrl('/batch-encrypt'), {
      key_id: request.keyId,
      items: request.items.map((item) => ({
        ...(item.itemId ? { item_id: item.itemId } : {}),
        plaintext: item.plaintext,
        ...(item.context ? { context: item.context } : {}),
      })),
    });
    const results: BatchEncryptResult[] = [];
    if (resp.success) {
      const wire = batchResults(resp.data, request.items);
      if (wire === undefined) {
        return this.refuse('MALFORMED_BATCH', MALFORMED_BATCH);
      }
      // A batch in which every item failed used no key version.
      if (wire.some((r) => !r.error) && !isKeyVersion(resp.data?.key_version)) {
        return this.refuse('MALFORMED_KEY_VERSION', 'the server answered no usable key version');
      }
      for (const [i, { error, ciphertext, nonce }] of wire.entries()) {
        const itemId = request.items[i]?.itemId;
        const id = itemId ? { itemId } : {};
        if (typeof error === 'string' && error !== '') {
          results.push({ ...id, error });
          continue;
        }
        if (typeof ciphertext !== 'string' || !isWrappedKey(ciphertext)) {
          return this.refuse('MALFORMED_CIPHERTEXT', `the server answered no base64 ciphertext for item ${i}`);
        }
        // Without a nonce it names, the caller cannot open the ciphertext.
        if (nonce !== undefined && (typeof nonce !== 'string' || !isWrappedKey(nonce))) {
          return this.refuse('MALFORMED_NONCE', `the server answered a nonce that is not base64 for item ${i}`);
        }
        results.push({ ...id, ciphertext, ...(nonce === undefined ? {} : { nonce }) });
      }
    }
    const failureCount = results.filter((r) => r.error !== undefined).length;
    return mapAnswer(resp, (w) => ({
      status: okStatus(),
      keyId: w.key_id ?? request.keyId,
      keyVersion: w.key_version ?? 0,
      results,
      successCount: results.length - failureCount,
      failureCount,
      timestamp: receivedAt(w.timestamp),
    }));
  }

  /**
   * Decrypt 1 to 100 items under one key in one request (POST /batch-decrypt)
   *
   * An item that fails does not fail the batch: its result carries an error.
   *
   * @param request - Key and items
   * @returns One result for each item, in the order of the request
   */
  async batchDecrypt(request: BatchDecryptRequest): Promise<ApiResponse<BatchDecryptResponse>> {
    const resp = await this.client.post<WireBatchResponse>(this.buildUrl('/batch-decrypt'), {
      key_id: request.keyId,
      items: request.items.map((item) => ({
        ...(item.itemId ? { item_id: item.itemId } : {}),
        ciphertext: item.ciphertext,
        ...(item.context ? { context: item.context } : {}),
        ...(item.nonce ? { nonce: item.nonce } : {}),
      })),
    });
    const results: BatchDecryptResult[] = [];
    if (resp.success) {
      const wire = batchResults(resp.data, request.items);
      if (wire === undefined) {
        return this.refuse('MALFORMED_BATCH', MALFORMED_BATCH);
      }
      for (const [i, { error, plaintext = '' }] of wire.entries()) {
        const itemId = request.items[i]?.itemId;
        const id = itemId ? { itemId } : {};
        if (typeof error === 'string' && error !== '') {
          results.push({ ...id, error });
          continue;
        }
        // The server leaves an empty plaintext out of the result.
        if (typeof plaintext !== 'string' || base64ByteLength(plaintext) === undefined) {
          return this.refuse('MALFORMED_PLAINTEXT', `the server answered no base64 plaintext for item ${i}`);
        }
        results.push({ ...id, plaintext });
      }
    }
    const failureCount = results.filter((r) => r.error !== undefined).length;
    return mapAnswer(resp, (w) => ({
      status: okStatus(),
      keyId: w.key_id ?? request.keyId,
      results,
      successCount: results.length - failureCount,
      failureCount,
      timestamp: receivedAt(w.timestamp),
    }));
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
    if (resp.success) {
      // A bodyless 2xx answer reaches here as '' (or undefined): no digest
      // is no successful hash.
      const w = resp.data;
      if (w === null || typeof w !== 'object') {
        return this.refuse('MALFORMED_DIGEST', 'the server answered no hash reply');
      }
      let named: HashAlgorithm | undefined;
      // A field of the wrong type (a null digest, a numeric name) is a
      // malformed reply, never a TypeError out of the SDK.
      if (w.digest !== undefined && typeof w.digest !== 'string') {
        return this.refuse('MALFORMED_DIGEST', 'the server answered a digest that is not a string');
      }
      if (w.hash !== undefined && typeof w.hash !== 'string') {
        return this.refuse('MALFORMED_DIGEST', 'the server answered a hash field that is not a string');
      }
      if (w.digest !== undefined) {
        // A digest's length cannot tell which hash made it: a reply that
        // does not name its algorithm is no attributable digest.
        if (w.hash === undefined) {
          return this.refuse('UNEXPECTED_HASH_ALGORITHM', 'the server answered a digest without naming its hash algorithm');
        }
        named = WIRE_HASH_NAMES[w.hash];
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
      status: okStatus(),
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
  async hmac(request: HMACRequest): Promise<ApiResponse<HMACResponse>> {
    const hash = hmacHash(request.hashAlgorithm);
    // The server MACs every other name with SHA256, so it is refused here.
    if (!DIGEST_HASHES.has(hash)) {
      return this.refuse('UNSUPPORTED_HASH_ALGORITHM', `the server computes HMAC only with SHA256, SHA384 or SHA512, not ${hash}`);
    }
    // A tag the server cannot verify is no usable HMAC. The known-broken
    // backend (go-quicbaas#1782, see HMAC_KNOWN_BROKEN) is gated here, by
    // name, without a request; on any other backend computing a tag is one
    // request, and verifying it is verifyHMAC's own.
    if (this.hmacKnownBroken) {
      return this.refuse(
        'HMAC_UNAVAILABLE',
        'the server keys each HMAC with a fresh data key (go-quicbaas#1782), so its tags never verify; HMAC is unavailable until the go-quicbaas pin bump (#2735)',
      );
    }
    const resp = await this.client.post<WireHMACResponse>(
      this.buildUrl(`/hmac/${this.encodePathSegment(request.keyId)}`),
      { data: request.message, hash },
    );
    if (resp.success) {
      const tag = isRecord(resp.data) ? resp.data.hmac : undefined;
      if (typeof tag !== 'string' || base64ByteLength(tag) !== DIGEST_BYTES[hash]) {
        return this.refuse('MALFORMED_HMAC', `the server answered no base64 ${hash} HMAC of ${DIGEST_BYTES[hash]} bytes`);
      }
    }
    return mapAnswer(resp, (w) => ({
      status: okStatus(),
      keyId: w.key_id ?? request.keyId,
      // The route MACs with the key's current version and does not name it.
      keyVersion: 0,
      hmac: w.hmac ?? '',
      hashAlgorithm: hash,
      timestamp: receivedAt(),
    }));
  }

  /**
   * Verify HMAC with a named KMS key (POST /hmac/{name}/verify)
   *
   * @param request - HMAC verification request
   * @returns Verification result
   */
  async verifyHMAC(request: VerifyHMACRequest): Promise<ApiResponse<VerifyHMACResponse>> {
    // The route verifies with the key's current version only. 0 names the
    // current version: it is the keyVersion hmac() answers.
    if (request.keyVersion !== undefined && request.keyVersion !== 0) {
      return this.refuse('UNSUPPORTED_KEY_VERSION', 'the server verifies HMAC with the current key version only; leave keyVersion unset');
    }
    const hash = hmacHash(request.hashAlgorithm);
    if (!DIGEST_HASHES.has(hash)) {
      return this.refuse('UNSUPPORTED_HASH_ALGORITHM', `the server verifies HMAC only with SHA256, SHA384 or SHA512, not ${hash}`);
    }
    // Verification is a request of its own: a tag computed by another client
    // (or by this one, before a key rotation) gets the server's verdict.
    // The pinned go-quicbaas (v0.12.0-alpha, go-quicbaas#1782) keys each HMAC
    // with a fresh random data key, so on that backend every verdict is
    // valid=false; the web page withholds HMAC until the pin bump (#2735).
    const resp = await this.client.post<WireVerifyHMACResponse>(
      this.buildUrl(`/hmac/${this.encodePathSegment(request.keyId)}/verify`),
      { data: request.message, hmac: request.hmac, hash },
    );
    // A reply without a boolean verdict is no verdict: never read it as valid.
    if (resp.success && !(isRecord(resp.data) && typeof resp.data.valid === 'boolean')) {
      return this.refuse('MALFORMED_VERIFY_RESULT', 'the server answered no HMAC verdict');
    }
    return mapAnswer(resp, (w) => ({
      status: okStatus(),
      keyId: request.keyId,
      keyVersion: 0,
      valid: w.valid === true,
      timestamp: receivedAt(),
    }));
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
    if (resp.success) {
      // A reply that is no object (null, '') or whose draw is no string is
      // no draw: refused, never a TypeError out of the SDK.
      const w: unknown = resp.data;
      if (!isRecord(w)) {
        return this.refuse('MISSING_RANDOM_BYTES', 'the server answered no random bytes');
      }
      const drawn = w.bytes ?? w.random_bytes;
      if (drawn === undefined || drawn === null) {
        return this.refuse('MISSING_RANDOM_BYTES', 'the server answered no random bytes');
      }
      if (typeof drawn !== 'string') {
        return this.refuse('SHORT_RANDOM_BYTES', 'the server answered random bytes that are not a base64 string');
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
      status: okStatus(),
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
    if (invalidKeySize(request.keySize)) {
      return this.refuse(INVALID_KEY_SIZE, KEY_SIZE_REFUSAL);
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
    if (resp.success) {
      const w: unknown = resp.data;
      const plaintext = isRecord(w) ? w.plaintext_key : undefined;
      const encrypted = isRecord(w) ? w.encrypted_key : undefined;
      if (typeof plaintext !== 'string' || !plaintext || typeof encrypted !== 'string' || !encrypted) {
        return this.refuse('MISSING_DATA_KEY', 'the server answered no plaintext or no encrypted data key');
      }
      // The route mints an AES-256 data key: anything else is no usable key.
      if (base64ByteLength(plaintext) !== DATA_KEY_BYTES) {
        return this.refuse(
          'MALFORMED_DATA_KEY',
          `the server answered a plaintext data key that is not ${DATA_KEY_BYTES} base64 bytes`,
        );
      }
      if (!isWrappedKey(encrypted)) {
        return this.refuse('MALFORMED_DATA_KEY', 'the server answered an encrypted data key that is not nonempty base64');
      }
    }
    return mapAnswer(resp, (w) => ({
      status: okStatus(),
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
    // UNSPECIFIED asks for the KEK's default, as an omitted field does
    // (encodeKMSGenerateWrappedDataKey in the Go REST SDK); only a concrete
    // override is refused.
    if (request.wrappingAlgorithm !== undefined && request.wrappingAlgorithm !== 'UNSPECIFIED') {
      return this.refuse(
        'UNSUPPORTED_WRAPPING_ALGORITHM',
        'the server takes no wrapping algorithm; leave wrappingAlgorithm unset',
      );
    }
    if (hasContext(request.context)) {
      return this.refuse(UNSUPPORTED_CONTEXT, CONTEXT_REFUSAL);
    }
    if (invalidKeySize(request.keySize)) {
      return this.refuse(INVALID_KEY_SIZE, KEY_SIZE_REFUSAL);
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
    if (resp.success) {
      const w: unknown = resp.data;
      const wrapped = isRecord(w) ? w.wrapped_key : undefined;
      if (typeof wrapped !== 'string' || !wrapped) {
        return this.refuse('MISSING_WRAPPED_KEY', 'the server answered no wrapped data key');
      }
      if (!isWrappedKey(wrapped)) {
        return this.refuse('MALFORMED_WRAPPED_KEY', 'the server answered a wrapped data key that is not nonempty base64');
      }
    }
    return mapAnswer(resp, (w) => ({
      status: okStatus(),
      wrappedKey: w.wrapped_key ?? '',
      wrappingKeyId: w.wrapping_key_id ?? request.wrappingKeyId,
      // The route reports no wrapping algorithm: UNSPECIFIED is the KEK's default.
      wrappingAlgorithm: 'UNSPECIFIED',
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
    // A status without the backend's type and state ({} or null) says
    // nothing about the backend: it is no successful status.
    if (resp.success) {
      const w: unknown = resp.data;
      const backendType = isRecord(w) ? w.backend_type : undefined;
      const backendStatus = isRecord(w) ? w.status : undefined;
      if (typeof backendType !== 'string' || !backendType || typeof backendStatus !== 'string' || !backendStatus) {
        return this.refuse('MALFORMED_BACKEND_STATUS', 'the server answered no backend type or backend status');
      }
      // The optional fields reach callers (the Crypto Tools page renders
      // device as text): a field of the wrong type makes the status unusable.
      const bad = isRecord(w) ? malformedBackendField(w) : undefined;
      if (bad !== undefined) {
        return this.refuse('MALFORMED_BACKEND_STATUS', `the server answered a backend status whose ${bad} has the wrong type`);
      }
    }
    return mapAnswer(resp, (w) => ({
      status: okStatus(),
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
