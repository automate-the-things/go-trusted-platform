// #2033 slice 6: the KMS key detail page reads GET /api/v1/kms/keys/{name}
// before it fetches; Rotate follows POST /api/v1/kms/keys/{name}/rotate,
// Delete (kms.deleteKey) DELETE /api/v1/kms/keys/{name}, and the Encrypt
// control of the key operations panel POST /api/v1/kms/encrypt/{name}.
import * as React from 'react';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const caps = vi.hoisted(() => ({ capability: vi.fn(), loading: false }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: caps.loading,
    error: undefined,
    capability: caps.capability,
  }),
}));

const { toast, kms } = vi.hoisted(() => ({
  toast: vi.fn(),
  kms: {
    getKey: vi.fn(),
    getKeyVersions: vi.fn(),
    deleteKey: vi.fn(),
    encrypt: vi.fn(),
    decrypt: vi.fn(),
    sign: vi.fn(),
    verify: vi.fn(),
  },
}));

vi.mock('next/navigation', () => ({
  usePathname: () => '/kms/key-one',
  useRouter: () => ({ push: vi.fn(), back: vi.fn() }),
}));
vi.mock('@/hooks', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/hooks')>()),
  useKMS: () => kms,
  useToast: () => ({ toast }),
}));

import KeyDetailPage from './key-detail-client';

const readOp = 'GET /api/v1/kms/keys/{name}';
const versionsOp = 'GET /api/v1/kms/keys/{name}/versions';
const rotateOp = 'POST /api/v1/kms/keys/{name}/rotate';
const deleteOp = 'DELETE /api/v1/kms/keys/{name}';
const encryptOp = 'POST /api/v1/kms/encrypt/{name}';
const reason = 'not-configured: kms';

function offOnly(off: string) {
  caps.capability.mockImplementation((op: string) =>
    op === off ? { enabled: false, reason } : { enabled: true },
  );
}

function button(name: string) {
  return screen.getByRole('button', { name }) as HTMLButtonElement;
}

// The page unwraps its params promise with use(), so it renders in an awaited act.
async function renderPage() {
  const params = Promise.resolve({ id: 'key-one' });
  await act(async () => {
    render(
      <React.Suspense fallback={null}>
        <KeyDetailPage params={params} />
      </React.Suspense>,
    );
  });
}

async function renderLoaded() {
  await renderPage();
  await screen.findByRole('heading', { name: 'key-one' });
}

function expectWithheld(name: string) {
  const b = button(name);
  expect(b.disabled).toBe(true);
  expect(b.getAttribute('title')).toBe(reason);
}

describe('KeyDetailPage capability gate', () => {
  beforeEach(() => {
    caps.loading = false;
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    for (const fn of Object.values(kms)) fn.mockReset();
    kms.getKey.mockResolvedValue({
      data: { key_id: 'key-one', name: 'key-one', algorithm: 'AES_256', status: 'ENABLED' },
    });
    kms.getKeyVersions.mockResolvedValue({ data: { keyId: 'key-one', versions: [] } });
    vi.spyOn(window, 'confirm').mockReturnValue(true);
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('shows the reason in place of the key and reads nothing when the key read op is off', async () => {
    offOnly(readOp);
    await renderPage();

    const card = await screen.findByTestId('kms-key-not-enabled');
    expect(card.textContent).toContain('not enabled on this server');
    expect(card.textContent).toContain(reason);
    expect(kms.getKey).not.toHaveBeenCalled();
    expect(kms.getKeyVersions).not.toHaveBeenCalled();
  });

  it('reads no key versions while the versions op is off', async () => {
    offOnly(versionsOp);
    await renderLoaded();
    const card = await screen.findByTestId('kms-key-versions-not-enabled');
    expect(card.textContent).toContain(reason);
    expect(kms.getKeyVersions).not.toHaveBeenCalled();
  });

  it('reads nothing while the capabilities load', async () => {
    caps.loading = true;
    caps.capability.mockImplementation(() => ({ enabled: false, reason: 'loading' }));
    await renderPage();

    await new Promise((r) => setTimeout(r, 0));
    expect(kms.getKey).not.toHaveBeenCalled();
    expect(screen.queryByTestId('kms-key-not-enabled')).toBeNull();
  });

  it('withholds Rotate while the rotate op is off', async () => {
    offOnly(rotateOp);
    await renderLoaded();
    expectWithheld('Rotate');
  });

  it('withholds Delete while the key delete op is off', async () => {
    offOnly(deleteOp);
    await renderLoaded();
    expectWithheld('Delete');
    fireEvent.click(button('Delete'));
    expect(kms.deleteKey).not.toHaveBeenCalled();
  });

  it('withholds Encrypt while the encrypt op is off', async () => {
    offOnly(encryptOp);
    await renderLoaded();
    fireEvent.change(screen.getByLabelText('Plaintext to Encrypt'), { target: { value: 'hello' } });
    expectWithheld('Encrypt');
  });

  it('labels the key delete control Delete and confirms a delete', async () => {
    await renderLoaded();
    vi.mocked(window.confirm).mockReturnValue(false);
    // #2057: Disable is the key status control (PUT /keys/{name}/status), not a delete.
    fireEvent.click(button('Disable'));
    expect(window.confirm).toHaveBeenLastCalledWith(expect.stringMatching(/^Disable key /));
    fireEvent.click(button('Delete'));
    expect(window.confirm).toHaveBeenCalledWith(expect.stringMatching(/^Delete key /));
    expect(kms.deleteKey).not.toHaveBeenCalled();
  });

  it('offers every control when the server does', async () => {
    await renderLoaded();
    expect(kms.getKey).toHaveBeenCalled();
    expect(kms.getKeyVersions).toHaveBeenCalledWith({ keyId: 'key-one' });
    fireEvent.change(screen.getByLabelText('Plaintext to Encrypt'), { target: { value: 'hello' } });
    for (const name of ['Rotate', 'Delete', 'Encrypt']) {
      const b = button(name);
      expect(b.disabled).toBe(false);
      expect(b.hasAttribute('title')).toBe(false);
    }
  });
});
