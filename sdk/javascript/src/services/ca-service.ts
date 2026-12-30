/**
 * Certificate Authority Service
 *
 * Provides operations for certificate management including issuance, revocation,
 * renewal, and CRL management.
 */

import type { ApiClient } from '../client/api-client.js';
import type { Transport } from '../transport/transport.js';
import type { ApiResponse } from '../types/api.js';
import { BaseService, type ListOptions } from './base-service.js';
import type {
  Certificate,
  CertificateSummary,
  CertificateRequest,
  RevokeCertificateRequest,
  RenewCertificateRequest,
  VerifyCertificateRequest,
  SignCSRRequest,
  SignCSRResponse,
  CAInfo,
  CATrustRequest,
  GetCAInfoResponse,
  InitCAResponse,
  InstallCACertificatesResponse,
  UninstallCACertificatesResponse,
  IssueCertificateResponse,
  GetCertificateResponse,
  ListCertificatesResponse,
  RevokeCertificateResponse,
  RenewCertificateResponse,
  VerifyCertificateResponse,
  GetCRLResponse,
  GetCABundleResponse,
} from '../types/ca.js';
import {
  CERTIFICATE_STATUS_PROTO_NAMES,
  CERTIFICATE_TYPE_PROTO_NAMES,
  KEY_ALGORITHM_PROTO_NAMES,
  REVOCATION_REASON_PROTO_NAMES,
} from '../types/ca.js';
import { decodeTextBytes, encodeTextBytes } from './wire-bytes.js';
import { decodeEnum, encodeEnum } from './wire-enum.js';

/** Decodes a base64 `bytes` field of a server answer. */
function decodeBase64(value: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(atob(value), (c) => c.charCodeAt(0));
}

/** Maps a successful answer's data and passes a refusal through. */
function mapData<W, T>(resp: ApiResponse<W>, map: (data: W) => T): ApiResponse<T> {
  const { data, ...rest } = resp;
  return resp.success && data !== undefined ? { ...rest, data: map(data) } : rest;
}

/**
 * The protojson body of a platform.v1.CertificateRequest. The REST decoder
 * is protojson: enums travel as their full protobuf names and `is_ca` as
 * `isCa`; anything else is discarded as unknown.
 */
function toWireCertificateRequest(request: CertificateRequest): Record<string, unknown> {
  const { keyAlgorithm, certificateType, isCA, ...rest } = request;
  const wire: Record<string, unknown> = { ...rest };
  if (keyAlgorithm !== undefined) {
    wire.keyAlgorithm = encodeEnum('keyAlgorithm', KEY_ALGORITHM_PROTO_NAMES, keyAlgorithm);
  }
  if (certificateType !== undefined) {
    wire.certificateType = encodeEnum('certificateType', CERTIFICATE_TYPE_PROTO_NAMES, certificateType);
  }
  if (isCA !== undefined) {
    wire.isCa = isCA;
  }
  return wire;
}

/** A platform.v1.Certificate as protojson writes it. */
type WireCertificate = Omit<Certificate, 'status' | 'keyAlgorithm' | 'isCA' | 'pem'> & {
  status: string;
  keyAlgorithm: string;
  isCa: boolean;
  /** base64 of the PEM text: the proto field is bytes */
  pem?: string;
};

/** Maps a wire certificate to the SDK record. */
function fromWireCertificate(wire: WireCertificate): Certificate {
  const { status, keyAlgorithm, isCa, pem, ...rest } = wire;
  const certificate: Certificate = {
    ...rest,
    status: decodeEnum(CERTIFICATE_STATUS_PROTO_NAMES, status, 'UNSPECIFIED'),
    keyAlgorithm: decodeEnum(KEY_ALGORITHM_PROTO_NAMES, keyAlgorithm, 'UNSPECIFIED'),
    isCA: isCa,
  };
  if (pem) {
    certificate.pem = decodeTextBytes(pem);
  }
  return certificate;
}

/** A platform.v1.CertificateSummary as protojson writes it. */
type WireCertificateSummary = Omit<CertificateSummary, 'status' | 'keyAlgorithm'> & {
  status: string;
  keyAlgorithm: string;
};

/** A platform.v1.CAInfo as protojson writes it: a root the CA lacks is null. */
type WireCAInfo = Omit<CAInfo, 'rootCert' | 'intermediates'> & {
  rootCert?: WireCertificateSummary | null;
  intermediates?: WireCertificateSummary[];
};

/** A platform.v1.InitCAResponse as protojson writes it. */
type WireInitCAResponse = Omit<InitCAResponse, 'caInfo'> & { caInfo: WireCAInfo };

/** Maps a wire certificate summary to the SDK record. */
function fromWireCertificateSummary(wire: WireCertificateSummary): CertificateSummary {
  return {
    ...wire,
    status: decodeEnum(CERTIFICATE_STATUS_PROTO_NAMES, wire.status, 'UNSPECIFIED'),
    keyAlgorithm: decodeEnum(KEY_ALGORITHM_PROTO_NAMES, wire.keyAlgorithm, 'UNSPECIFIED'),
  };
}

/** Maps the wire CA information to the SDK record. */
function fromWireCAInfo(wire: WireCAInfo): CAInfo {
  const { rootCert, intermediates, ...rest } = wire;
  const info: CAInfo = { ...rest, intermediates: (intermediates ?? []).map(fromWireCertificateSummary) };
  if (rootCert) {
    info.rootCert = fromWireCertificateSummary(rootCert);
  }
  return info;
}

/** The body of the two trust store calls: only what the caller set. */
function toTrustBody(request: CATrustRequest): { includeIntermediates?: boolean } {
  return request.includeIntermediates === undefined ? {} : { includeIntermediates: request.includeIntermediates };
}

/**
 * Certificate Authority Service class
 *
 * @example
 * ```typescript
 * const client = new PlatformClient({ baseUrl: 'https://api.example.com' });
 *
 * // Get CA info
 * const info = await client.ca.getInfo();
 *
 * // Issue a certificate
 * const cert = await client.ca.issueCertificate({
 *   subject: { commonName: 'example.com' },
 *   validDays: 365,
 * });
 *
 * // Revoke a certificate
 * await client.ca.revokeCertificate({
 *   serial: cert.data.certificate.serial,
 *   reason: 'KEY_COMPROMISE',
 * });
 * ```
 */
export class CAService extends BaseService {
  /**
   * Creates a new CA service instance
   *
   * @param client - The API client to use for requests
   */
  constructor(client: Transport | ApiClient) {
    super(client, '/v1/ca');
  }

  /**
   * Get CA information
   *
   * @returns CA information including root cert and intermediate certs
   */
  async getInfo(): Promise<ApiResponse<GetCAInfoResponse>> {
    return this.client.get<GetCAInfoResponse>(this.buildUrl('/info'));
  }

  /**
   * Initialize the CA of the server (POST /v1/ca/init).
   *
   * Needs a platform token with the `ca:create` scope; without it the server
   * answers 403, which is returned as it is. A CA that is already initialized
   * is left alone, and `status.message` says so. The request is never retried:
   * after a lost answer, read the state with getInfo.
   *
   * @returns The CA information after the call
   */
  async initCA(): Promise<ApiResponse<InitCAResponse>> {
    // When the answer is lost after the CA was created, a replayed POST would
    // answer "already initialised" and hide what this call did.
    const response = await this.client.post<WireInitCAResponse>(
      this.buildUrl('/init'),
      {},
      { retry: { enabled: false } }
    );
    return mapData(response, (data) => ({ ...data, caInfo: fromWireCAInfo(data.caInfo) }));
  }

  /**
   * Install the CA's certificates in the trust store directory of the server's
   * host (POST /v1/ca/trust/install).
   *
   * Needs a platform token with the `trust:write` scope; without it the server
   * answers 403, which is returned as it is. Certificates that are already
   * installed are left alone, and `status.message` says so.
   *
   * @param request - Whether to install the intermediate certificate too
   * @returns The number of certificates written and the path of the root
   */
  async installCACertificates(request: CATrustRequest = {}): Promise<ApiResponse<InstallCACertificatesResponse>> {
    return this.client.post<InstallCACertificatesResponse>(this.buildUrl('/trust/install'), toTrustBody(request));
  }

  /**
   * Remove the CA's certificates from the trust store directory of the
   * server's host (POST /v1/ca/trust/uninstall).
   *
   * Needs a platform token with the `trust:write` scope; without it the server
   * answers 403, which is returned as it is. When nothing is installed the
   * call succeeds, and `status.message` says so.
   *
   * @param request - Whether to remove the intermediate certificate too
   * @returns The number of certificates removed
   */
  async uninstallCACertificates(request: CATrustRequest = {}): Promise<ApiResponse<UninstallCACertificatesResponse>> {
    return this.client.post<UninstallCACertificatesResponse>(this.buildUrl('/trust/uninstall'), toTrustBody(request));
  }

  /**
   * Get CA root certificate
   *
   * @returns CA root certificate
   */
  async getRootCertificate(): Promise<ApiResponse<Certificate>> {
    return this.client.get<Certificate>(this.buildUrl('/root'));
  }

  /**
   * List all certificates
   *
   * @param options - Pagination and filter options
   * @returns List of certificate summaries
   */
  async listCertificates(options?: ListOptions): Promise<ApiResponse<ListCertificatesResponse>> {
    return this.client.get<ListCertificatesResponse>(this.buildUrl('/certificates', options));
  }

  /**
   * Get certificate by serial number
   *
   * @param serial - Certificate serial number (hex)
   * @returns Certificate details
   */
  async getCertificate(serial: string): Promise<ApiResponse<GetCertificateResponse>> {
    return this.client.get<GetCertificateResponse>(
      this.buildUrl(`/certificates/${this.encodePathSegment(serial)}`)
    );
  }

  /**
   * Issue a new certificate
   *
   * @param request - Certificate request with subject and configuration
   * @returns Issued certificate
   */
  async issueCertificate(request: CertificateRequest): Promise<ApiResponse<IssueCertificateResponse>> {
    return this.client.post<IssueCertificateResponse>(this.buildUrl('/certificates'), {
      request: toWireCertificateRequest(request),
    });
  }

  /**
   * Certify the KMS key a CSR names, for code signing only
   * (POST /v1/ca/sign-csr; the server answers 201).
   *
   * Needs a platform token with the `ca:sign-csr` scope; without it the
   * server answers 403, which is returned as it is. The request is never
   * retried: after a lost answer, look the certificate up before signing again.
   *
   * @param request - The PEM CSR and the validity in days
   * @returns The issued certificate, in the Certificate shape
   */
  async signCSR(request: SignCSRRequest): Promise<ApiResponse<SignCSRResponse>> {
    const body: { csrPem: string; validDays?: number } = { csrPem: request.csrPem };
    if (request.validDays !== undefined) {
      body.validDays = request.validDays;
    }
    // Signing is not idempotent: when the answer is lost after the CA signed, a
    // replayed POST would issue a second certificate, so this never retries.
    const response = await this.client.post<Omit<SignCSRResponse, 'certificate'> & { certificate?: WireCertificate }>(
      this.buildUrl('/sign-csr'),
      body,
      { retry: { enabled: false } }
    );
    const { data, ...outcome } = response;
    if (!data) {
      return outcome;
    }
    const { certificate, ...reply } = data;
    return { ...outcome, data: certificate ? { ...reply, certificate: fromWireCertificate(certificate) } : reply };
  }

  /**
   * Revoke a certificate
   *
   * @param request - Revocation request with serial and reason
   * @returns Revocation result
   */
  async revokeCertificate(request: RevokeCertificateRequest): Promise<ApiResponse<RevokeCertificateResponse>> {
    // The router serves revocation as DELETE /certificates/{serial} and reads
    // the reason and deleteKeys from the request body.
    return this.client.delete<RevokeCertificateResponse>(
      this.buildUrl(`/certificates/${this.encodePathSegment(request.serial)}`),
      undefined,
      { reason: encodeEnum('reason', REVOCATION_REASON_PROTO_NAMES, request.reason), deleteKeys: request.deleteKeys }
    );
  }

  /**
   * Renew a certificate
   *
   * @param request - Renewal request with serial and options
   * @returns Renewed certificate
   */
  async renewCertificate(request: RenewCertificateRequest): Promise<ApiResponse<RenewCertificateResponse>> {
    return this.client.post<RenewCertificateResponse>(
      this.buildUrl(`/certificates/${this.encodePathSegment(request.serial)}/renew`),
      { validDays: request.validDays, preserveSans: request.preserveSans, newSans: request.newSans }
    );
  }

  /**
   * Verify a certificate
   *
   * @param request - Verification request with certificate and options
   * @returns Verification result; `revoked` is set only when verifyRevocation was
   */
  async verifyCertificate(request: VerifyCertificateRequest): Promise<ApiResponse<VerifyCertificateResponse>> {
    // certificate_pem is a bytes field, which protojson reads as base64.
    const body: VerifyCertificateRequest = { ...request };
    if (request.certificatePem !== undefined) {
      body.certificatePem = encodeTextBytes(request.certificatePem);
    }
    const response = await this.client.post<VerifyCertificateResponse>(this.buildUrl('/certificates/verify'), body);
    if (!response.data) {
      return response;
    }
    // The wire field is a plain bool: false also when nothing was checked.
    const { revoked, ...verdict } = response.data;
    return {
      ...response,
      data: request.verifyRevocation ? { ...verdict, revoked: revoked ?? false } : verdict,
    };
  }

  /**
   * Get Certificate Revocation List (CRL)
   *
   * @returns CRL data
   */
  async getCRL(): Promise<ApiResponse<GetCRLResponse>> {
    return this.client.get<GetCRLResponse>(this.buildUrl('/crl'));
  }

  /**
   * Get the CRL as DER bytes, decoded from the /crl answer
   *
   * @returns CRL binary data
   */
  async downloadCRL(): Promise<ApiResponse<ArrayBuffer>> {
    return mapData(await this.getCRL(), (data) => decodeBase64(data.crl.data).buffer);
  }

  /**
   * Get CA certificate bundle
   *
   * @returns CA bundle with all certificates in chain
   */
  async getBundle(): Promise<ApiResponse<GetCABundleResponse>> {
    return this.client.get<GetCABundleResponse>(this.buildUrl('/bundle'));
  }

  /**
   * Get the CA bundle as PEM text, decoded from the /bundle answer
   *
   * @returns PEM-encoded bundle
   */
  async downloadBundle(): Promise<ApiResponse<string>> {
    return mapData(await this.getBundle(), (data) => new TextDecoder().decode(decodeBase64(data.bundle.pem)));
  }

  /**
   * Download certificate in PEM format
   *
   * @param serial - Certificate serial number
   * @returns PEM-encoded certificate
   */
  async downloadCertificatePEM(serial: string): Promise<ApiResponse<string>> {
    return this.client.get<string>(
      this.buildUrl(`/certificates/${this.encodePathSegment(serial)}/download`),
      { headers: { Accept: 'application/x-pem-file' } }
    );
  }

  /**
   * Download certificate in DER format
   *
   * @param serial - Certificate serial number
   * @returns DER-encoded certificate
   */
  async downloadCertificateDER(serial: string): Promise<ApiResponse<ArrayBuffer>> {
    return this.client.get<ArrayBuffer>(
      this.buildUrl(`/certificates/${this.encodePathSegment(serial)}/download`),
      { headers: { Accept: 'application/x-x509-ca-cert' } }
    );
  }

  /**
   * Get certificate chain for a certificate
   *
   * @param serial - Certificate serial number
   * @returns Certificate chain
   */
  async getCertificateChain(serial: string): Promise<ApiResponse<CertificateSummary[]>> {
    return this.client.get<CertificateSummary[]>(
      this.buildUrl(`/certificates/${this.encodePathSegment(serial)}/chain`)
    );
  }

  /**
   * Check if a certificate is revoked
   *
   * @param serial - Certificate serial number
   * @returns Revocation status
   */
  async isRevoked(serial: string): Promise<ApiResponse<{ revoked: boolean; reason?: string; revokedAt?: string }>> {
    return this.client.get<{ revoked: boolean; reason?: string; revokedAt?: string }>(
      this.buildUrl(`/certificates/${this.encodePathSegment(serial)}/status`)
    );
  }
}
