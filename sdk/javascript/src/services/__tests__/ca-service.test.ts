/**
 * Unit tests for the CA request bodies.
 *
 * `pkg/webservice/v1/rest/ca/handlers.go` decodes request bodies with
 * protojson, which accepts only the full enum name and the protobuf JSON
 * field names: a short key algorithm such as 'RSA_4096' is discarded and the
 * certificate is issued with the default algorithm. These tests pin the
 * protobuf shape on the wire.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { CAService } from '../ca-service.js';
import { ApiClient } from '../../client/api-client.js';
import type { CertificateType, KeyAlgorithm, RevocationReason } from '../../types/ca.js';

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
    baseUrl: 'https://api.example.com',
  } as unknown as ApiClient;
}

describe('CAService request bodies', () => {
  let service: CAService;
  let mockClient: ApiClient;

  beforeEach(() => {
    mockClient = createMockApiClient();
    service = new CAService(mockClient);
    vi.mocked(mockClient.post).mockResolvedValue({ success: true, data: {} });
  });

  describe('issueCertificate', () => {
    it('wraps the request and sends protobuf names', async () => {
      await service.issueCertificate({
        subject: { commonName: 'www.example.com' },
        keyAlgorithm: 'RSA_4096',
        certificateType: 'SERVER',
        isCA: false,
        validDays: 30,
      });

      expect(mockClient.post).toHaveBeenCalledWith('/v1/ca/certificates', {
        request: {
          subject: { commonName: 'www.example.com' },
          keyAlgorithm: 'KEY_ALGORITHM_RSA_4096',
          certificateType: 'CERTIFICATE_TYPE_SERVER',
          isCa: false,
          validDays: 30,
        },
      });
    });

    it('leaves out the enums and isCa the caller did not set', async () => {
      await service.issueCertificate({ subject: { commonName: 'www.example.com' } });

      expect(mockClient.post).toHaveBeenCalledWith('/v1/ca/certificates', {
        request: { subject: { commonName: 'www.example.com' } },
      });
    });

    it.each<[KeyAlgorithm, string]>([
      ['UNSPECIFIED', 'KEY_ALGORITHM_UNSPECIFIED'],
      ['RSA_2048', 'KEY_ALGORITHM_RSA_2048'],
      ['RSA_3072', 'KEY_ALGORITHM_RSA_3072'],
      ['RSA_4096', 'KEY_ALGORITHM_RSA_4096'],
      ['ECDSA_P256', 'KEY_ALGORITHM_ECDSA_P256'],
      ['ECDSA_P384', 'KEY_ALGORITHM_ECDSA_P384'],
      ['ECDSA_P521', 'KEY_ALGORITHM_ECDSA_P521'],
      ['ED25519', 'KEY_ALGORITHM_ED25519'],
      ['DILITHIUM2', 'KEY_ALGORITHM_DILITHIUM2'],
      ['DILITHIUM3', 'KEY_ALGORITHM_DILITHIUM3'],
      ['DILITHIUM5', 'KEY_ALGORITHM_DILITHIUM5'],
    ])('sends key algorithm %s as %s', async (keyAlgorithm, protoName) => {
      await service.issueCertificate({ subject: { commonName: 'a' }, keyAlgorithm });

      expect(mockClient.post).toHaveBeenCalledWith('/v1/ca/certificates', {
        request: { subject: { commonName: 'a' }, keyAlgorithm: protoName },
      });
    });

    it.each<[CertificateType, string]>([
      ['UNSPECIFIED', 'CERTIFICATE_TYPE_UNSPECIFIED'],
      ['SERVER', 'CERTIFICATE_TYPE_SERVER'],
      ['CLIENT', 'CERTIFICATE_TYPE_CLIENT'],
      ['CA', 'CERTIFICATE_TYPE_CA'],
      ['CODE_SIGNING', 'CERTIFICATE_TYPE_CODE_SIGNING'],
      ['EMAIL', 'CERTIFICATE_TYPE_EMAIL'],
    ])('sends certificate type %s as %s', async (certificateType, protoName) => {
      await service.issueCertificate({ subject: { commonName: 'a' }, certificateType });

      expect(mockClient.post).toHaveBeenCalledWith('/v1/ca/certificates', {
        request: { subject: { commonName: 'a' }, certificateType: protoName },
      });
    });
  });

  describe('revokeCertificate', () => {
    it.each<[RevocationReason, string]>([
      ['UNSPECIFIED', 'REVOCATION_REASON_UNSPECIFIED'],
      ['KEY_COMPROMISE', 'REVOCATION_REASON_KEY_COMPROMISE'],
      ['CA_COMPROMISE', 'REVOCATION_REASON_CA_COMPROMISE'],
      ['AFFILIATION_CHANGED', 'REVOCATION_REASON_AFFILIATION_CHANGED'],
      ['SUPERSEDED', 'REVOCATION_REASON_SUPERSEDED'],
      ['CESSATION_OF_OPERATION', 'REVOCATION_REASON_CESSATION_OF_OPERATION'],
      ['CERTIFICATE_HOLD', 'REVOCATION_REASON_CERTIFICATE_HOLD'],
      ['REMOVE_FROM_CRL', 'REVOCATION_REASON_REMOVE_FROM_CRL'],
      ['PRIVILEGE_WITHDRAWN', 'REVOCATION_REASON_PRIVILEGE_WITHDRAWN'],
      ['AA_COMPROMISE', 'REVOCATION_REASON_AA_COMPROMISE'],
    ])('sends reason %s as %s', async (reason, protoName) => {
      await service.revokeCertificate({ serial: 'ab12', reason, deleteKeys: true });

      // DELETE /certificates/{serial} is the only revocation route the router serves.
      expect(mockClient.post).not.toHaveBeenCalled();
      expect(mockClient.delete).toHaveBeenCalledWith('/v1/ca/certificates/ab12', undefined, {
        reason: protoName,
        deleteKeys: true,
      });
    });
  });

  // POST /api/v1/ca/sign-csr decodes a protojson SignCSRRequest (csrPem,
  // validDays); TestSDKJSSignCSRBody sends this exact body through the
  // real handler.
  describe('signCSR', () => {
    const noRetry = { retry: { enabled: false } };
    const csrPem = '-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n';

    it('posts csrPem and validDays to /v1/ca/sign-csr and returns the certificate answer', async () => {
      const answer = {
        success: true,
        data: {
          status: { success: true, message: 'certificate issued' },
          certificate: {
            serial: '0a1b',
            status: 'CERTIFICATE_STATUS_VALID',
            keyAlgorithm: 'KEY_ALGORITHM_ECDSA_P256',
            isCa: false,
            pem: 'LS0tLS1CRUdJTg==',
          },
        },
      };
      vi.mocked(mockClient.post).mockResolvedValue(answer);

      const result = await service.signCSR({ csrPem, validDays: 30 });

      expect(mockClient.post).toHaveBeenCalledTimes(1);
      expect(mockClient.post).toHaveBeenCalledWith('/v1/ca/sign-csr', { csrPem, validDays: 30 }, noRetry);
      expect(result).toEqual({
        success: true,
        data: {
          status: { success: true, message: 'certificate issued' },
          certificate: {
            serial: '0a1b',
            status: 'VALID',
            keyAlgorithm: 'ECDSA_P256',
            isCA: false,
            pem: '-----BEGIN',
          },
        },
      });
    });

    it('leaves validDays out when it is not given', async () => {
      await service.signCSR({ csrPem });

      expect(mockClient.post).toHaveBeenCalledWith('/v1/ca/sign-csr', { csrPem }, noRetry);
    });

    it('is sent once when the answer is lost, so one call cannot sign twice', async () => {
      const fetch = vi.fn(() => Promise.reject(new TypeError('fetch failed')));
      const client = new ApiClient({
        baseUrl: 'https://api.example.com',
        fetch: fetch as unknown as typeof globalThis.fetch,
        retry: { maxRetries: 2, initialDelayMs: 1, maxDelayMs: 1 },
      });

      const result = await new CAService(client).signCSR({ csrPem, validDays: 30 });

      expect(result.success).toBe(false);
      expect(fetch).toHaveBeenCalledTimes(1);
    });

    it('returns the 403 of a caller without the ca:sign-csr scope as it is', async () => {
      const refusal = {
        success: false,
        error: {
          code: 'FORBIDDEN',
          message: 'signing a CSR requires a platform token with the ca:sign-csr scope',
          status: 403,
        },
      };
      vi.mocked(mockClient.post).mockResolvedValue(refusal);

      const result = await service.signCSR({ csrPem, validDays: 30 });

      expect(result).toEqual(refusal);
    });
  });

  // TestSDKJSInitCABody sends this exact body through the real handler.
  describe('initCA', () => {
    it('posts an empty object to /v1/ca/init and decodes the CA information', async () => {
      const summary = {
        serial: '0a1b',
        commonName: 'Example Root CA',
        status: 'CERTIFICATE_STATUS_VALID',
        keyAlgorithm: 'KEY_ALGORITHM_ECDSA_P256',
      };
      const answer = {
        success: true,
        data: {
          status: { success: true, message: 'CA initialised' },
          caInfo: {
            commonName: 'Example Root CA',
            isInitialized: true,
            rootCert: summary,
            intermediates: [{ ...summary, serial: '0a1c' }],
            keyStores: [],
          },
          timestamp: '2026-12-28T00:00:00Z',
        },
      };
      vi.mocked(mockClient.post).mockResolvedValue(answer);

      const result = await service.initCA();

      const decoded = { ...summary, status: 'VALID', keyAlgorithm: 'ECDSA_P256' };
      expect(mockClient.post).toHaveBeenCalledTimes(1);
      expect(mockClient.post).toHaveBeenCalledWith('/v1/ca/init', {}, { retry: { enabled: false } });
      expect(result).toEqual({
        success: true,
        data: {
          status: { success: true, message: 'CA initialised' },
          caInfo: {
            commonName: 'Example Root CA',
            isInitialized: true,
            rootCert: decoded,
            intermediates: [{ ...decoded, serial: '0a1c' }],
            keyStores: [],
          },
          timestamp: '2026-12-28T00:00:00Z',
        },
      });
    });

    it('leaves the root out when the server answers null for it', async () => {
      vi.mocked(mockClient.post).mockResolvedValue({
        success: true,
        data: { caInfo: { isInitialized: true, rootCert: null, intermediates: [] } },
      });

      const result = await service.initCA();

      expect(result.data).toEqual({ caInfo: { isInitialized: true, intermediates: [] } });
    });

    it('is sent once when the answer is lost', async () => {
      const fetch = vi.fn(() => Promise.reject(new TypeError('fetch failed')));
      const client = new ApiClient({
        baseUrl: 'https://api.example.com',
        fetch: fetch as unknown as typeof globalThis.fetch,
        retry: { maxRetries: 2, initialDelayMs: 1, maxDelayMs: 1 },
      });

      const result = await new CAService(client).initCA();

      expect(result.success).toBe(false);
      expect(fetch).toHaveBeenCalledTimes(1);
    });

    it('returns the 403 of a caller without the ca:create scope as it is', async () => {
      const refusal = {
        success: false,
        error: { code: 'FORBIDDEN', message: 'missing scope ca:create', status: 403 },
      };
      vi.mocked(mockClient.post).mockResolvedValue(refusal);

      expect(await service.initCA()).toEqual(refusal);
    });
  });

  // TestSDKJSInstallCACertificatesBody sends these bodies through the real handler.
  describe('installCACertificates', () => {
    it('posts includeIntermediates to /v1/ca/trust/install and returns the answer', async () => {
      const answer = {
        success: true,
        data: {
          status: { success: true, message: 'CA certificates installed' },
          certificatesInstalled: 2,
          installPath: '/tmp/ca.crt',
          timestamp: '2026-12-28T00:00:00Z',
        },
      };
      vi.mocked(mockClient.post).mockResolvedValue(answer);

      const result = await service.installCACertificates({ includeIntermediates: true });

      expect(mockClient.post).toHaveBeenCalledTimes(1);
      expect(mockClient.post).toHaveBeenCalledWith('/v1/ca/trust/install', { includeIntermediates: true });
      expect(result).toEqual(answer);
    });

    it('sends false as given and leaves the field out when it is not set', async () => {
      await service.installCACertificates({ includeIntermediates: false });
      await service.installCACertificates({});
      await service.installCACertificates();

      expect(vi.mocked(mockClient.post).mock.calls).toStrictEqual([
        ['/v1/ca/trust/install', { includeIntermediates: false }],
        ['/v1/ca/trust/install', {}],
        ['/v1/ca/trust/install', {}],
      ]);
    });

    it('returns the 403 of a caller without the trust:write scope as it is', async () => {
      const refusal = {
        success: false,
        error: { code: 'FORBIDDEN', message: 'missing scope trust:write', status: 403 },
      };
      vi.mocked(mockClient.post).mockResolvedValue(refusal);

      expect(await service.installCACertificates({ includeIntermediates: true })).toEqual(refusal);
    });
  });

  // TestSDKJSUninstallCACertificatesBody sends these bodies through the real handler.
  describe('uninstallCACertificates', () => {
    it('posts includeIntermediates to /v1/ca/trust/uninstall and returns the answer', async () => {
      const answer = {
        success: true,
        data: {
          status: { success: true, message: 'CA certificates removed' },
          certificatesRemoved: 2,
          timestamp: '2026-12-28T00:00:00Z',
        },
      };
      vi.mocked(mockClient.post).mockResolvedValue(answer);

      const result = await service.uninstallCACertificates({ includeIntermediates: true });

      expect(mockClient.post).toHaveBeenCalledTimes(1);
      expect(mockClient.post).toHaveBeenCalledWith('/v1/ca/trust/uninstall', { includeIntermediates: true });
      expect(result).toEqual(answer);
    });

    it('sends false as given and leaves the field out when it is not set', async () => {
      await service.uninstallCACertificates({ includeIntermediates: false });
      await service.uninstallCACertificates({});
      await service.uninstallCACertificates();

      expect(vi.mocked(mockClient.post).mock.calls).toStrictEqual([
        ['/v1/ca/trust/uninstall', { includeIntermediates: false }],
        ['/v1/ca/trust/uninstall', {}],
        ['/v1/ca/trust/uninstall', {}],
      ]);
    });

    it('returns the 403 of a caller without the trust:write scope as it is', async () => {
      const refusal = {
        success: false,
        error: { code: 'FORBIDDEN', message: 'missing scope trust:write', status: 403 },
      };
      vi.mocked(mockClient.post).mockResolvedValue(refusal);

      expect(await service.uninstallCACertificates({ includeIntermediates: true })).toEqual(refusal);
    });
  });

  describe('verifyCertificate', () => {
    it('returns the revoked flag the server answers', async () => {
      const answer = {
        success: true,
        data: {
          status: { success: true, message: '' },
          valid: false,
          chain: [],
          errors: ['certificate revoked'],
          warnings: [],
          timestamp: '2026-12-23T10:00:00Z',
          revoked: true,
        },
      };
      vi.mocked(mockClient.post).mockResolvedValue(answer);

      const result = await service.verifyCertificate({ certificatePem: 'pem', verifyRevocation: true });

      expect(mockClient.post).toHaveBeenCalledWith('/v1/ca/certificates/verify', {
        certificatePem: 'cGVt',
        verifyRevocation: true,
      });
      expect(result.data?.revoked).toBe(true);
    });

    // certificate_pem is a bytes field: TestSDKJSVerifyCertificateBody sends
    // this encoding through the real decoder and has PEM text refused.
    it('sends a PEM certificate as the base64 of its text and leaves the request alone', async () => {
      const certificatePem = `-----BEGIN CERTIFICATE-----
MIIBTzCCAQGgAwIBAgIUEA9HqXq0vBM0A34mJanuUUlS+uwwBQYDK2VwMB0xGzAZ
BgNVBAMMEnZlcmlmeS5leGFtcGxlLmNvbTAeFw0yNjEyMjMxMTQ5NTNaFw0zNjEy
MjAxMTQ5NTNaMB0xGzAZBgNVBAMMEnZlcmlmeS5leGFtcGxlLmNvbTAqMAUGAytl
cAMhAM+mmbML1oNLMzQAjRGNWet8EkY5DEUSb76KQAkU8ynIo1MwUTAdBgNVHQ4E
FgQUSq9TR4lAj9WlXG0ebZEtONZ9+owwHwYDVR0jBBgwFoAUSq9TR4lAj9WlXG0e
bZEtONZ9+owwDwYDVR0TAQH/BAUwAwEB/zAFBgMrZXADQQCqW83FPg2oi3vImFhu
OSJz9xoumKOe4YiP+wadEtgnuQiNqS848gmcD1c+2NDi+idqcaUhnSqHDMjnFqjy
+nEN
-----END CERTIFICATE-----
`;
      const request = { certificatePem, trustedRoots: ['MAA='] };

      await service.verifyCertificate(request);

      const body = vi.mocked(mockClient.post).mock.calls[0]?.[1] as typeof request;
      expect(body.certificatePem).toMatch(/^[A-Za-z0-9+/]+=*$/);
      expect(atob(body.certificatePem)).toBe(certificatePem);
      expect(body.trustedRoots).toEqual(['MAA=']);
      expect(request.certificatePem).toBe(certificatePem);
    });

    it('reports false when the requested check found no revocation', async () => {
      vi.mocked(mockClient.post).mockResolvedValue({ success: true, data: { valid: true } });

      const result = await service.verifyCertificate({ certificatePem: 'pem', verifyRevocation: true });

      expect(result.data?.revoked).toBe(false);
    });

    it.each([{}, { verifyRevocation: false }])('gives no verdict when the request is %j', async (options) => {
      vi.mocked(mockClient.post).mockResolvedValue({ success: true, data: { valid: true, revoked: false } });

      const result = await service.verifyCertificate({ certificatePem: 'pem', ...options });

      expect(result.data).toEqual({ valid: true });
    });

    it('returns a failed revocation lookup as the error it is', async () => {
      const refusal = {
        success: false,
        error: { code: 'UNAVAILABLE', message: 'certificate revocation status could not be established', status: 503 },
      };
      vi.mocked(mockClient.post).mockResolvedValue(refusal);

      const result = await service.verifyCertificate({ certificatePem: 'pem', verifyRevocation: true });

      expect(result).toBe(refusal);
    });
  });
});
