import * as React from 'react';
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import KeyDetailPage from './key-detail-client';

// #2057: the key detail page's Disable and Enable buttons set the key's
// status through KeyManagementService.UpdateKeyStatus (PUT
// /keys/{name}/status), gated on the server's capabilities listing. Disable
// used to send DELETE /keys/{name}, which destroys the key.

vi.mock('next/navigation', () => ({
  useParams: () => ({ id: 'app-key' }),
  usePathname: () => '/kms/app-key',
  useRouter: () => ({ push: vi.fn(), back: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
}));

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const STATUS_OP = 'PUT /api/v1/kms/keys/{name}/status';
const VERSIONS_OP = 'GET /api/v1/kms/keys/{name}/versions';
const KEY = '/api/v1/kms/keys/app-key';

function caps(off: string[] = []): Answer {
  // main's #2033 gate reads the key only when the server lists the key read.
  const capabilities = [STATUS_OP, 'GET /api/v1/kms/keys/{name}', VERSIONS_OP].map((op) =>
    off.includes(op)
      ? { op, kind: 'route', enabled: false, reason: 'not-configured: kms' }
      : { op, kind: 'route', enabled: true },
  );
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.filter((c) => c.enabled).length });
}

function routes(status: string, off: string[] = []): Record<string, Answer> {
  return {
    'GET /api/v1/capabilities': caps(off),
    [`GET ${KEY}`]: ok({ key_id: 'app-key', name: 'app-key', algorithm: 'AES-256-GCM', status, version: 1 }),
    [`PUT ${KEY}/status`]: ok({ key_id: 'app-key', version: 1, status: status === 'ENABLED' ? 'DISABLED' : 'ENABLED' }),
    // KeyManagementService.GetKeyVersions: version 2 current, version 1 disabled.
    [`GET ${KEY}/versions`]: ok({
      versions: [
        { version: 2, status: 'ENABLED', algorithm: 'AES-256-GCM', created_at: 1767225600 },
        { version: 1, status: 'DISABLED', algorithm: 'AES-256-GCM', created_at: 1764547200, disabled_at: 1767225600 },
      ],
    }),
  };
}

const params = Promise.resolve({ id: 'app-key' });

async function renderPage() {
  vi.stubGlobal('confirm', () => true);
  await act(async () => {
    render(
      withControlPlane(
        <React.Suspense fallback={null}>
          <KeyDetailPage params={params} />
        </React.Suspense>,
      ),
    );
  });
  await screen.findByRole('heading', { level: 1, name: 'app-key' }, { timeout: 5000 });
}

async function clickWhenEnabled(name: string) {
  await waitFor(() =>
    expect(screen.getByRole('button', { name }).getAttribute('data-capability-enabled')).toBe('true'),
  );
  await act(async () => {
    fireEvent.click(screen.getByRole('button', { name }));
  });
}

describe('KeyDetailPage key status', () => {
  it('Disable PUTs DISABLED to the status route and deletes nothing', async () => {
    const sent = stubControlPlane(routes('ENABLED'));
    await renderPage();
    await clickWhenEnabled('Disable');
    await waitFor(() =>
      expect(sent).toContainEqual({ method: 'PUT', path: `${KEY}/status`, body: { status: 'DISABLED' } }),
    );
    expect(sent.some((r) => r.method === 'DELETE')).toBe(false);
  });

  it('a disabled key offers Enable, which PUTs ENABLED', async () => {
    const sent = stubControlPlane(routes('DISABLED'));
    await renderPage();
    expect(screen.queryByRole('button', { name: 'Disable' })).toBeNull();
    await clickWhenEnabled('Enable');
    await waitFor(() =>
      expect(sent).toContainEqual({ method: 'PUT', path: `${KEY}/status`, body: { status: 'ENABLED' } }),
    );
  });

  it('holds Disable when the server lists UpdateKeyStatus off', async () => {
    const sent = stubControlPlane(routes('ENABLED', [STATUS_OP]));
    await renderPage();
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Disable' }).getAttribute('data-capability-enabled')).toBe('false'),
    );
    fireEvent.click(screen.getByRole('button', { name: 'Disable' }));
    expect(sent.some((r) => r.method === 'PUT')).toBe(false);
  });
});

// #2057: the Key Versions card lists KeyManagementService.GetKeyVersions
// (GET /keys/{name}/versions), gated on its own capability op.
describe('KeyDetailPage key versions', () => {
  const versionReads = (sent: { method: string; path: string }[]) =>
    sent.filter((r) => r.method === 'GET' && r.path === `${KEY}/versions`).length;

  it('lists every version the server answers', async () => {
    stubControlPlane(routes('ENABLED'));
    await renderPage();
    const table = await screen.findByTestId('kms-key-versions');
    await waitFor(() => expect(within(table).getAllByTestId(/^kms-key-version-\d+$/)).toHaveLength(2));
    const v2 = within(table).getByTestId('kms-key-version-2');
    expect(v2.textContent).toContain('ENABLED');
    expect(v2.textContent).toContain('AES_256');
    const v1 = within(table).getByTestId('kms-key-version-1');
    expect(v1.textContent).toContain('DISABLED');
    expect(v1.textContent).toContain(new Date(1767225600 * 1000).toLocaleString());
  });

  it('reads the versions again after a status change', async () => {
    const sent = stubControlPlane(routes('ENABLED'));
    await renderPage();
    await screen.findByTestId('kms-key-version-2');
    const before = versionReads(sent);
    expect(before).toBeGreaterThan(0);
    await clickWhenEnabled('Disable');
    await waitFor(() => expect(versionReads(sent)).toBeGreaterThan(before));
  });

  it('shows the reason and reads no versions when the versions op is off', async () => {
    const sent = stubControlPlane(routes('ENABLED', [VERSIONS_OP]));
    await renderPage();
    const card = await screen.findByTestId('kms-key-versions-not-enabled');
    expect(card.textContent).toContain('not enabled on this server');
    expect(card.textContent).toContain('not-configured: kms');
    expect(screen.queryByTestId('kms-key-versions')).toBeNull();
    expect(versionReads(sent)).toBe(0);
  });
});
