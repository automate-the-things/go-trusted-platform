import * as React from 'react';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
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
const KEY = '/api/v1/kms/keys/app-key';

function caps(off: string[] = []): Answer {
  // main's #2033 gate reads the key only when the server lists the key read.
  const capabilities = [STATUS_OP, 'GET /api/v1/kms/keys/{name}'].map((op) =>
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
