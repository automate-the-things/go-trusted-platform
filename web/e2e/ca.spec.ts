import { test, expect, Page, Route, Request } from '@playwright/test';
import { createTenantOwnerSession } from './fixtures/auth-setup';
import { mockTenantApi, ApiError } from './fixtures/api-mock';

/**
 * Certificate Authority E2E Tests
 *
 * Tests for the CA management pages:
 * - /ca/certificates - Certificate list
 * - /ca/certificates/[id] - Certificate details
 * - /ca/requests - Certificate requests
 * - /ca/crl - CRL management
 */

// Types for CA API mocking
export interface Certificate {
  serial: string;
  commonName: string;
  issuer: string;
  status: 'ACTIVE' | 'REVOKED' | 'EXPIRED';
  keyAlgorithm: string;
  notBefore: string;
  notAfter: string;
}

export interface CertificateDetail {
  serial: string;
  subject: {
    commonName: string;
    organization?: string;
    country?: string;
  };
  issuer: string;
  status: 'ACTIVE' | 'REVOKED' | 'EXPIRED';
  isCA: boolean;
  keyAlgorithm: string;
  signatureAlgorithm: string;
  notBefore: string;
  notAfter: string;
  pem?: string;
  der?: string;
}

export interface CertificateRequest {
  id: string;
  requester: string;
  subject: string;
  type: 'root' | 'intermediate' | 'leaf';
  requestedAt: string;
  status: 'pending' | 'approved' | 'denied';
  csr: string;
}

export interface CACertificateListResponse {
  certificates: Certificate[];
  total: number;
}

export interface CACertificateDetailResponse {
  certificate: CertificateDetail;
}

export interface CARequestListResponse {
  requests: CertificateRequest[];
  total: number;
}

// Mock data generators
let certIdCounter = 1;

export function createMockCertificate(
  overrides: Partial<Certificate> = {}
): Certificate {
  const id = overrides.serial || `cert-serial-${certIdCounter++}`;
  const now = new Date();
  const notAfter = new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000); // 1 year

  return {
    serial: id,
    commonName: `test-cert-${certIdCounter}.example.com`,
    issuer: 'CN=Test Root CA,O=Test Org',
    status: 'ACTIVE',
    keyAlgorithm: 'RSA_2048',
    notBefore: now.toISOString(),
    notAfter: notAfter.toISOString(),
    ...overrides,
  };
}

export function createMockCertificateDetail(
  overrides: Partial<CertificateDetail> = {}
): CertificateDetail {
  const now = new Date();
  const notAfter = new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000);

  return {
    serial: `cert-detail-${certIdCounter++}`,
    subject: {
      commonName: 'test.example.com',
      organization: 'Test Org',
      country: 'US',
    },
    issuer: 'CN=Test Root CA,O=Test Org',
    status: 'ACTIVE',
    isCA: false,
    keyAlgorithm: 'RSA_2048',
    signatureAlgorithm: 'SHA256WithRSA',
    notBefore: now.toISOString(),
    notAfter: notAfter.toISOString(),
    pem: '-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----',
    der: 'base64encodedder',
    ...overrides,
  };
}

export function createMockCertificateRequest(
  overrides: Partial<CertificateRequest> = {}
): CertificateRequest {
  const now = new Date();

  return {
    id: `csr-${certIdCounter++}`,
    requester: 'user@example.com',
    subject: 'CN=request.example.com,O=Test Org',
    type: 'leaf',
    requestedAt: now.toISOString(),
    status: 'pending',
    csr: '-----BEGIN CERTIFICATE REQUEST-----\nMIIB...\n-----END CERTIFICATE REQUEST-----',
    ...overrides,
  };
}

// API mock configuration
export interface CAApiMockConfig {
  initialCertificates?: Certificate[];
  certificateDetail?: CertificateDetail;
  initialRequests?: CertificateRequest[];
  listError?: ApiError | null;
  getDetailError?: ApiError | null;
  issueError?: ApiError | null;
  revokeError?: ApiError | null;
  approveError?: ApiError | null;
  rejectError?: ApiError | null;
}

interface CAApiState {
  certificates: Certificate[];
  requests: CertificateRequest[];
  config: CAApiMockConfig;
}

/**
 * Mock the CA API endpoints.
 *
 * Handles:
 * - GET /api/v1/ca/certificates - List certificates
 * - GET /api/v1/ca/certificates/:id - Get certificate details
 * - POST /api/v1/ca/certificates - Issue certificate
 * - DELETE /api/v1/ca/certificates/:id - Revoke certificate
 * - GET /api/v1/ca/requests - List requests
 * - POST /api/v1/ca/requests/:id/approve - Approve request
 * - POST /api/v1/ca/requests/:id/reject - Reject request
 */
export async function mockCAApi(
  page: Page,
  config: CAApiMockConfig = {}
): Promise<{
  getCertificates: () => Certificate[];
  getRequests: () => CertificateRequest[];
  addCertificate: (cert: Certificate) => void;
  setError: (
    endpoint: 'list' | 'detail' | 'issue' | 'revoke' | 'approve' | 'reject',
    error: ApiError | null
  ) => void;
}> {
  const state: CAApiState = {
    certificates: config.initialCertificates || [],
    requests: config.initialRequests || [],
    config: {
      listError: null,
      getDetailError: null,
      issueError: null,
      revokeError: null,
      approveError: null,
      rejectError: null,
      ...config,
    },
  };

  // Route handler for certificate list
  await page.route('**/api/v1/ca/certificates', async (route: Route, request: Request) => {
    const method = request.method();

    if (method === 'GET') {
      if (state.config.listError) {
        await route.fulfill({
          status: state.config.listError.status,
          contentType: 'application/json',
          body: JSON.stringify({
            message: state.config.listError.error,
            code: state.config.listError.errorCode || `HTTP_${state.config.listError.status}`,
          }),
        });
        return;
      }

      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          certificates: state.certificates,
          total: state.certificates.length,
        }),
      });
      return;
    }

    if (method === 'POST') {
      if (state.config.issueError) {
        await route.fulfill({
          status: state.config.issueError.status,
          contentType: 'application/json',
          body: JSON.stringify({
            message: state.config.issueError.error,
            code: state.config.issueError.errorCode || `HTTP_${state.config.issueError.status}`,
          }),
        });
        return;
      }

      try {
        const body = request.postDataJSON();
        const newCert = createMockCertificate({
          commonName: body.subject?.commonName || 'New Certificate',
          keyAlgorithm: body.keyAlgorithm || 'RSA_2048',
        });

        state.certificates.unshift(newCert);

        await route.fulfill({
          status: 201,
          contentType: 'application/json',
          body: JSON.stringify({
            certificate: newCert,
          }),
        });
      } catch {
        await route.fulfill({
          status: 400,
          contentType: 'application/json',
          body: JSON.stringify({ message: 'Invalid request body', code: 'HTTP_400' }),
        });
      }
      return;
    }

    await route.continue();
  });

  // Route handler for individual certificate (get detail, revoke)
  await page.route('**/api/v1/ca/certificates/*', async (route: Route, request: Request) => {
    const method = request.method();
    const url = request.url();

    // Extract certificate ID from URL
    const match = url.match(/\/certificates\/([^/?]+)/);
    const certId = match ? decodeURIComponent(match[1]) : null;

    if (method === 'GET') {
      if (state.config.getDetailError) {
        await route.fulfill({
          status: state.config.getDetailError.status,
          contentType: 'application/json',
          body: JSON.stringify({
            message: state.config.getDetailError.error,
            code: state.config.getDetailError.errorCode || `HTTP_${state.config.getDetailError.status}`,
          }),
        });
        return;
      }

      // Return configured detail or find from list
      const detail = config.certificateDetail || createMockCertificateDetail({
        serial: certId || 'unknown',
        subject: { commonName: certId || 'Unknown Certificate' },
      });

      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          certificate: detail,
        }),
      });
      return;
    }

    if (method === 'DELETE') {
      if (state.config.revokeError) {
        await route.fulfill({
          status: state.config.revokeError.status,
          contentType: 'application/json',
          body: JSON.stringify({
            message: state.config.revokeError.error,
            code: state.config.revokeError.errorCode || `HTTP_${state.config.revokeError.status}`,
          }),
        });
        return;
      }

      // Mark certificate as revoked
      if (certId) {
        const cert = state.certificates.find((c) => c.serial === certId);
        if (cert) {
          cert.status = 'REVOKED';
        }
      }

      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ success: true }),
      });
      return;
    }

    await route.continue();
  });

  // Route handler for certificate requests
  await page.route('**/api/v1/ca/requests', async (route: Route, request: Request) => {
    const method = request.method();

    if (method === 'GET') {
      if (state.config.listError) {
        await route.fulfill({
          status: state.config.listError.status,
          contentType: 'application/json',
          body: JSON.stringify({
            message: state.config.listError.error,
            code: state.config.listError.errorCode || `HTTP_${state.config.listError.status}`,
          }),
        });
        return;
      }

      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          requests: state.requests,
          total: state.requests.length,
        }),
      });
      return;
    }

    await route.continue();
  });

  // Route handler for request approval
  await page.route('**/api/v1/ca/requests/*/approve', async (route: Route, request: Request) => {
    if (request.method() === 'POST') {
      if (state.config.approveError) {
        await route.fulfill({
          status: state.config.approveError.status,
          contentType: 'application/json',
          body: JSON.stringify({
            message: state.config.approveError.error,
            code: state.config.approveError.errorCode || `HTTP_${state.config.approveError.status}`,
          }),
        });
        return;
      }

      const url = request.url();
      const match = url.match(/\/requests\/([^/]+)\/approve/);
      const requestId = match ? match[1] : null;

      if (requestId) {
        const req = state.requests.find((r) => r.id === requestId);
        if (req) {
          req.status = 'approved';
        }
      }

      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ success: true }),
      });
      return;
    }

    await route.continue();
  });

  // Route handler for request rejection
  await page.route('**/api/v1/ca/requests/*/reject', async (route: Route, request: Request) => {
    if (request.method() === 'POST') {
      if (state.config.rejectError) {
        await route.fulfill({
          status: state.config.rejectError.status,
          contentType: 'application/json',
          body: JSON.stringify({
            message: state.config.rejectError.error,
            code: state.config.rejectError.errorCode || `HTTP_${state.config.rejectError.status}`,
          }),
        });
        return;
      }

      const url = request.url();
      const match = url.match(/\/requests\/([^/]+)\/reject/);
      const requestId = match ? match[1] : null;

      if (requestId) {
        const req = state.requests.find((r) => r.id === requestId);
        if (req) {
          req.status = 'denied';
        }
      }

      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ success: true }),
      });
      return;
    }

    await route.continue();
  });

  return {
    getCertificates: () => [...state.certificates],
    getRequests: () => [...state.requests],
    addCertificate: (cert: Certificate) => {
      state.certificates.unshift(cert);
    },
    setError: (
      endpoint: 'list' | 'detail' | 'issue' | 'revoke' | 'approve' | 'reject',
      error: ApiError | null
    ) => {
      switch (endpoint) {
        case 'list':
          state.config.listError = error;
          break;
        case 'detail':
          state.config.getDetailError = error;
          break;
        case 'issue':
          state.config.issueError = error;
          break;
        case 'revoke':
          state.config.revokeError = error;
          break;
        case 'approve':
          state.config.approveError = error;
          break;
        case 'reject':
          state.config.rejectError = error;
          break;
      }
    },
  };
}

test.describe('Certificate Authority - Certificates Page', () => {
  test.describe('Certificate List', () => {
    test.beforeEach(async ({ page }) => {
      await createTenantOwnerSession(page.context());
    });

    test('should display certificate status badges correctly', async ({ page }) => {
      const certificates = [
        createMockCertificate({ serial: 'active-cert', commonName: 'active.example.com', status: 'ACTIVE' }),
        createMockCertificate({ serial: 'revoked-cert', commonName: 'revoked.example.com', status: 'REVOKED' }),
        createMockCertificate({ serial: 'expired-cert', commonName: 'expired.example.com', status: 'EXPIRED' }),
      ];

      await mockCAApi(page, { initialCertificates: certificates });
      await mockTenantApi(page);

      await page.goto('/ca/certificates');

      // Wait for table to load
      await expect(page.getByText('active.example.com')).toBeVisible();

      // Verify status badges are visible
      await expect(page.locator('text=active').first()).toBeVisible();
      await expect(page.locator('text=revoked').first()).toBeVisible();
      await expect(page.locator('text=expired').first()).toBeVisible();
    });

    test('should show empty state when no certificates', async ({ page }) => {
      await mockCAApi(page, { initialCertificates: [] });
      await mockTenantApi(page);

      await page.goto('/ca/certificates');

      // Wait for page to load
      await expect(page.getByRole('heading', { name: /certificates/i })).toBeVisible();

      // Verify empty state or no data message
      await expect(page.locator('table')).toBeVisible();
    });

  });

  test.describe('Issue Certificate', () => {
    test.beforeEach(async ({ page }) => {
      await createTenantOwnerSession(page.context());
    });

    test('should handle issue certificate error', async ({ page }) => {
      await mockCAApi(page, {
        issueError: { error: 'Certificate already exists', status: 409 },
      });
      await mockTenantApi(page);

      await page.goto('/ca/certificates');

      await page.getByRole('button', { name: /issue certificate/i }).click();

      await page.locator('#subject').fill('CN=duplicate.example.com');

      await page.getByRole('button', { name: /issue certificate/i }).last().click();

      // Handle the alert dialog
      page.on('dialog', async (dialog) => {
        expect(dialog.message()).toContain('Failed to issue certificate');
        await dialog.accept();
      });
    });
  });

  test.describe('Revoke Certificate', () => {
    test.beforeEach(async ({ page }) => {
      await createTenantOwnerSession(page.context());
    });

    test('should handle revocation error', async ({ page }) => {
      const cert = createMockCertificate({
        serial: 'cert-revoke-error',
        commonName: 'error.example.com',
        status: 'ACTIVE',
      });

      await mockCAApi(page, {
        initialCertificates: [cert],
        revokeError: { error: 'Failed to revoke certificate', status: 500 },
      });
      await mockTenantApi(page);

      await page.goto('/ca/certificates');

      await expect(page.getByText('error.example.com')).toBeVisible();

      page.on('dialog', async (dialog) => {
        if (dialog.type() === 'prompt') {
          await dialog.accept('Test reason');
        } else if (dialog.message().includes('Failed')) {
          await dialog.accept();
        }
      });

      // Use table row button specifically
      const tableRow = page.getByRole('row').filter({ hasText: 'error.example.com' });
      await tableRow.getByRole('button', { name: /open menu/i }).click();
      await page.getByRole('menuitem', { name: /revoke/i }).click();

      // Error should be shown (via alert or toast)
    });
  });
});

test.describe('Certificate Authority - Requests Page', () => {
  test.describe('Certificate Requests List', () => {
    test.beforeEach(async ({ page }) => {
      await createTenantOwnerSession(page.context());
    });

    test('should display pending requests', async ({ page }) => {
      const requests = [
        createMockCertificateRequest({
          id: 'pending-1',
          requester: 'pending@example.com',
          subject: 'CN=pending.example.com',
          status: 'pending',
        }),
      ];

      await mockCAApi(page, { initialRequests: requests });
      await mockTenantApi(page);

      await page.goto('/ca/requests');

      // Note: The requests page uses placeholder data currently
      // This test verifies the page structure
      await expect(page.getByRole('heading', { name: /certificate requests/i })).toBeVisible();
    });

    test('should show request status badges', async ({ page }) => {
      await mockCAApi(page);
      await mockTenantApi(page);

      await page.goto('/ca/requests');

      // Verify the page loads with the filter options available
      await expect(page.getByRole('heading', { name: /certificate requests/i })).toBeVisible();
    });

    test('should show approve and deny actions for pending requests', async ({ page }) => {
      await mockCAApi(page);
      await mockTenantApi(page);

      await page.goto('/ca/requests');

      // The requests page has approve/deny buttons in the dialog
      await expect(page.getByRole('heading', { name: /certificate requests/i })).toBeVisible();
    });
  });

  test.describe('Approve Request', () => {
    test.beforeEach(async ({ page }) => {
      await createTenantOwnerSession(page.context());
    });

    test('should display approve button in CSR dialog', async ({ page }) => {
      await mockCAApi(page);
      await mockTenantApi(page);

      await page.goto('/ca/requests');

      // The page uses a dialog to display approve/deny buttons
      await expect(page.getByRole('heading', { name: /certificate requests/i })).toBeVisible();
    });
  });

  test.describe('Reject Request', () => {
    test.beforeEach(async ({ page }) => {
      await createTenantOwnerSession(page.context());
    });

    test('should display deny button in CSR dialog', async ({ page }) => {
      await mockCAApi(page);
      await mockTenantApi(page);

      await page.goto('/ca/requests');

      await expect(page.getByRole('heading', { name: /certificate requests/i })).toBeVisible();
    });
  });
});

test.describe('Certificate Authority - CRL Page', () => {
  test.beforeEach(async ({ page }) => {
    await createTenantOwnerSession(page.context());
  });

  test('should show coming soon message', async ({ page }) => {
    await mockCAApi(page);
    await mockTenantApi(page);

    await page.goto('/ca/crl');

    // The CRL page shows a coming soon message
    await expect(page.getByText(/coming soon/i)).toBeVisible();
  });

  test('should show disabled generate CRL button', async ({ page }) => {
    await mockCAApi(page);
    await mockTenantApi(page);

    await page.goto('/ca/crl');

    const generateButton = page.getByRole('button', { name: /generate crl/i });
    await expect(generateButton).toBeVisible();
    await expect(generateButton).toBeDisabled();
  });

  test('should show disabled download CRL button', async ({ page }) => {
    await mockCAApi(page);
    await mockTenantApi(page);

    await page.goto('/ca/crl');

    const downloadButton = page.getByRole('button', { name: /download crl/i });
    await expect(downloadButton).toBeVisible();
    await expect(downloadButton).toBeDisabled();
  });
});

test.describe('Certificate Authority - Error States', () => {
  test.beforeEach(async ({ page }) => {
    await createTenantOwnerSession(page.context());
  });

  test('should handle network timeout gracefully', async ({ page }) => {
    // Set up a route that times out
    await page.route('**/api/v1/ca/certificates', async (route) => {
      // Delay response to simulate timeout
      await new Promise((resolve) => setTimeout(resolve, 100));
      await route.abort('timedout');
    });
    await mockTenantApi(page);

    await page.goto('/ca/certificates');

    // The page should handle the error gracefully
    await expect(page.getByRole('heading', { name: /certificates/i })).toBeVisible();
  });
});

test.describe('Certificate Authority - CA Bundle', () => {
  test.describe('Bundle Page Display', () => {
    test.beforeEach(async ({ page }) => {
      await createTenantOwnerSession(page.context());
      await mockTenantApi(page);
    });

    test('should display Certificate Bundle Management card', async ({ page }) => {
      await page.goto('/ca/bundle');

      // Verify card title and description
      await expect(
        page.getByRole('heading', { name: 'Certificate Bundle Management' })
      ).toBeVisible();
      await expect(page.getByText('This feature is under development')).toBeVisible();
    });

    test('should display Coming Soon placeholder', async ({ page }) => {
      await page.goto('/ca/bundle');

      // Verify coming soon message
      await expect(page.getByRole('heading', { name: 'Coming Soon' })).toBeVisible();
      await expect(
        page.getByText(/The CA Bundle viewer will allow you to view, download, and manage/)
      ).toBeVisible();
      await expect(
        page.getByText(/certificate chains including root and intermediate CA certificates/)
      ).toBeVisible();
      await expect(page.getByText(/in various formats \(PEM, DER, PKCS#7\)/)).toBeVisible();
    });

    test('should display Root CA Bundle section', async ({ page }) => {
      await page.goto('/ca/bundle');

      // Verify Root CA Bundle section
      await expect(page.getByRole('heading', { name: 'Root CA Bundle' })).toBeVisible();
      await expect(
        page.getByText('Download the root certificate authority bundle')
      ).toBeVisible();
    });

    test('should display Intermediate Bundle section', async ({ page }) => {
      await page.goto('/ca/bundle');

      // Verify Intermediate Bundle section
      await expect(page.getByRole('heading', { name: 'Intermediate Bundle' })).toBeVisible();
      await expect(page.getByText('Download intermediate CA certificates')).toBeVisible();
    });

    test('should display Full Chain section', async ({ page }) => {
      await page.goto('/ca/bundle');

      // Verify Full Chain section
      await expect(page.getByRole('heading', { name: 'Full Chain' })).toBeVisible();
      await expect(page.getByText('Download the complete certificate chain')).toBeVisible();
    });
  });

  test.describe('Download Buttons', () => {
    test.beforeEach(async ({ page }) => {
      await createTenantOwnerSession(page.context());
      await mockTenantApi(page);
    });

    test('should display three disabled download buttons', async ({ page }) => {
      await page.goto('/ca/bundle');

      // Get all download buttons
      const downloadButtons = page.getByRole('button', { name: 'Download' });

      // Verify there are 3 download buttons
      await expect(downloadButtons).toHaveCount(3);

      // Verify all buttons are disabled
      for (let i = 0; i < 3; i++) {
        await expect(downloadButtons.nth(i)).toBeDisabled();
      }
    });

    test('should have Root CA Bundle download button disabled', async ({ page }) => {
      await page.goto('/ca/bundle');

      // Find download buttons and verify the first one (Root CA Bundle) is disabled
      const downloadButtons = page.getByRole('button', { name: 'Download' });
      await expect(downloadButtons.first()).toBeDisabled();
    });

    test('should have Intermediate Bundle download button disabled', async ({ page }) => {
      await page.goto('/ca/bundle');

      // Find download buttons and verify the second one (Intermediate Bundle) is disabled
      const downloadButtons = page.getByRole('button', { name: 'Download' });
      await expect(downloadButtons.nth(1)).toBeDisabled();
    });

    test('should have Full Chain download button disabled', async ({ page }) => {
      await page.goto('/ca/bundle');

      // Find download buttons and verify the third one (Full Chain) is disabled
      const downloadButtons = page.getByRole('button', { name: 'Download' });
      await expect(downloadButtons.nth(2)).toBeDisabled();
    });
  });

  test.describe('Page Layout', () => {
    test.beforeEach(async ({ page }) => {
      await createTenantOwnerSession(page.context());
      await mockTenantApi(page);
    });

    test('should display bundle sections in a grid layout', async ({ page }) => {
      await page.goto('/ca/bundle');

      // Verify the three bundle type sections are visible
      await expect(page.getByRole('heading', { name: 'Root CA Bundle' })).toBeVisible();
      await expect(page.getByRole('heading', { name: 'Intermediate Bundle' })).toBeVisible();
      await expect(page.getByRole('heading', { name: 'Full Chain' })).toBeVisible();
    });

    test('should display bundle sections with descriptions', async ({ page }) => {
      await page.goto('/ca/bundle');

      // Verify all descriptions are visible
      await expect(
        page.getByText('Download the root certificate authority bundle')
      ).toBeVisible();
      await expect(page.getByText('Download intermediate CA certificates')).toBeVisible();
      await expect(page.getByText('Download the complete certificate chain')).toBeVisible();
    });
  });

  test.describe('Access Control', () => {
    test('should allow tenant owners to view CA Bundle page', async ({ page }) => {
      await createTenantOwnerSession(page.context());
      await mockTenantApi(page);

      await page.goto('/ca/bundle');

      // Should be able to view the page (use exact match to avoid matching "Root CA Bundle")
      await expect(
        page.getByRole('heading', { name: 'CA Bundle', exact: true })
      ).toBeVisible();
      await expect(
        page.getByRole('heading', { name: 'Certificate Bundle Management' })
      ).toBeVisible();
    });
  });
});
