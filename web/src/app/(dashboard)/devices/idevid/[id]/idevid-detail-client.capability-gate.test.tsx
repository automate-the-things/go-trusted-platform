// #2033 slice 3: the IDevID detail page reads GET /api/v1/idevid/info before
// it fetches; Renew follows POST /api/v1/idevid/generate and DELETE
// /api/v1/idevid, Revoke DELETE /api/v1/idevid/certificate and Download
// GET /api/v1/idevid/certificate. Verify Chain requests no route.
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const caps = vi.hoisted(() => ({ capability: vi.fn(), loading: false }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: caps.loading,
    error: undefined,
    capability: caps.capability,
  }),
}));

const { toast, push, service } = vi.hoisted(() => ({
  toast: vi.fn(),
  push: vi.fn(),
  service: {
    getIDevIDInfo: vi.fn(),
    deleteIDevID: vi.fn(),
    generateIDevID: vi.fn(),
    deleteIDevIDCertificate: vi.fn(),
    getIDevIDCertificate: vi.fn(),
  },
}));

vi.mock('next/navigation', () => ({
  useParams: () => ({ id: 'idv-1' }),
  usePathname: () => '/devices/idevid/idv-1',
  useRouter: () => ({ push, back: vi.fn() }),
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast }) }));
vi.mock('@/hooks', async () => {
  const sdk = await import('trusted-platform-sdk');
  return { useMutation: sdk.useMutation, useIDevID: () => service };
});

import IDevIDDetailPage from './idevid-detail-client';

const infoOp = 'GET /api/v1/idevid/info';
const generateOp = 'POST /api/v1/idevid/generate';
const deleteOp = 'DELETE /api/v1/idevid';
const revokeOp = 'DELETE /api/v1/idevid/certificate';
const downloadOp = 'GET /api/v1/idevid/certificate';
const reason = 'not-configured: idevid';

const detail = {
  deviceName: 'dev-one',
  status: 'active',
  subject: 'CN=dev-one',
  serialNumber: '01',
  signatureAlgorithm: 'SHA256-RSA',
  issuedAt: '2026-01-01T00:00:00Z',
  expiresAt: '2030-01-01T00:00:00Z',
  keyAlgorithm: 'RSA',
  keySize: 2048,
  publicKey: 'pk',
  chain: { certificate: 'c', intermediate: [], root: 'r' },
  extensions: {},
  renewals: [],
};

function offOnly(off: string) {
  caps.capability.mockImplementation((op: string) =>
    op === off ? { enabled: false, reason } : { enabled: true },
  );
}

function button(name: string) {
  return screen.getByRole('button', { name }) as HTMLButtonElement;
}

async function renderLoaded() {
  render(<IDevIDDetailPage />);
  await screen.findByRole('heading', { name: 'dev-one' });
}

function expectWithheld(name: string) {
  const b = button(name);
  expect(b.disabled).toBe(true);
  expect(b.getAttribute('title')).toBe(reason);
}

describe('IDevIDDetailPage capability gate', () => {
  beforeEach(() => {
    caps.loading = false;
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    for (const fn of Object.values(service)) fn.mockReset();
    service.getIDevIDInfo.mockResolvedValue({ data: detail });
    vi.spyOn(window, 'confirm').mockReturnValue(true);
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('shows the reason in place of the details and reads nothing when the info op is off', async () => {
    offOnly(infoOp);
    render(<IDevIDDetailPage />);

    expect((await screen.findByTestId('idevid-detail-not-enabled')).textContent).toContain(reason);
    expect(service.getIDevIDInfo).not.toHaveBeenCalled();
    expect(screen.queryByText('Certificate not found')).toBeNull();
  });

  it('reads nothing while the capabilities load', async () => {
    caps.loading = true;
    caps.capability.mockImplementation(() => ({ enabled: false, reason: 'loading' }));
    render(<IDevIDDetailPage />);

    await new Promise((r) => setTimeout(r, 0));
    expect(service.getIDevIDInfo).not.toHaveBeenCalled();
    expect(screen.queryByTestId('idevid-detail-not-enabled')).toBeNull();
  });

  it('withholds Renew while the generate op is off', async () => {
    offOnly(generateOp);
    await renderLoaded();
    expectWithheld('Renew');
    fireEvent.click(button('Renew'));
    expect(service.deleteIDevID).not.toHaveBeenCalled();
  });

  it('withholds Renew while the delete op is off', async () => {
    offOnly(deleteOp);
    await renderLoaded();
    expectWithheld('Renew');
  });

  it('names exactly one op on every gated control, Renew nested under generate', async () => {
    caps.capability.mockImplementation((op: string) =>
      op === generateOp || op === deleteOp ? { enabled: false, reason: `off: ${op}` } : { enabled: true },
    );
    await renderLoaded();
    for (const el of Array.from(document.querySelectorAll('[data-capability-op]'))) {
      expect(el.getAttribute('data-capability-op')).not.toContain(',');
    }
    const renew = button('Renew');
    expect(renew.getAttribute('data-capability-op')).toBe(deleteOp);
    expect(renew.getAttribute('data-capability-enabled')).toBe('false');
    expect(renew.getAttribute('title')).toBe(`off: ${deleteOp}`);
    const outer = renew.parentElement?.closest('[data-capability-op]');
    expect(outer?.getAttribute('data-capability-op')).toBe(generateOp);
    expect(outer?.getAttribute('data-capability-enabled')).toBe('false');
    expect(outer?.getAttribute('aria-disabled')).toBe('true');
    expect(outer?.getAttribute('title')).toBe(`off: ${generateOp}`);
  });

  it('withholds Revoke while the revoke op is off', async () => {
    offOnly(revokeOp);
    await renderLoaded();
    expectWithheld('Revoke');
    fireEvent.click(button('Revoke'));
    expect(window.confirm).not.toHaveBeenCalled();
  });

  it('withholds Download while the certificate read op is off', async () => {
    offOnly(downloadOp);
    await renderLoaded();
    expectWithheld('Download');
    fireEvent.click(button('Download'));
    expect(service.getIDevIDCertificate).not.toHaveBeenCalled();
  });

  it('offers every control when the server does', async () => {
    await renderLoaded();
    expect(service.getIDevIDInfo).toHaveBeenCalled();
    for (const name of ['Renew', 'Revoke', 'Download']) {
      const b = button(name);
      expect(b.disabled).toBe(false);
      expect(b.hasAttribute('title')).toBe(false);
    }
  });
});
