import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import KMSCryptoToolsPage from './page';

// The crypto tools page drives the real SDK client through the stubbed fetch
// (#2057): backend status is read on load, hash, random, HMAC compute and
// verify, data key and wrapped data key each call their KMS route; every
// control is gated on the server's capabilities listing.

const STATUS_OP = 'GET /api/v1/kms/backend/status';
const HASH_OP = 'POST /api/v1/kms/hash';
const RANDOM_OP = 'POST /api/v1/kms/random';
const HMAC_OP = 'POST /api/v1/kms/hmac/{name}';
const VERIFY_OP = 'POST /api/v1/kms/hmac/{name}/verify';
const DATA_KEY_OP = 'POST /api/v1/kms/data-keys';
// The SDK refuses a plaintext data key that is not 32 bytes.
const KEY32 = 'BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=';
const WRAPPED_OP = 'POST /api/v1/kms/data-keys/wrapped';
const CAPS_PATH = 'GET /api/v1/capabilities';

const KMS_OPS = [STATUS_OP, HASH_OP, RANDOM_OP, HMAC_OP, VERIFY_OP, DATA_KEY_OP, WRAPPED_OP];

function caps(off: string[] = []): Answer {
  const capabilities = KMS_OPS.map((op) =>
    off.includes(op)
      ? { op, kind: 'route', enabled: false, reason: 'not-configured: kms' }
      : { op, kind: 'route', enabled: true },
  );
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.filter((c) => c.enabled).length });
}

const routes = (): Record<string, Answer> => ({
  [CAPS_PATH]: caps(),
  [STATUS_OP]: ok({ backend_type: 'software', status: 'ready' }),
  // SHA-256 of "hello": the SDK refuses a digest of any other length.
  [HASH_OP]: ok({ hash: 'SHA-256', digest: 'LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=' }),
  [RANDOM_OP]: ok({ bytes: 'AAEC' }),
  'POST /api/v1/kms/hmac/mac-key': ok({ key_id: 'mac-key', hmac: 'bWFj' }),
  'POST /api/v1/kms/hmac/mac-key/verify': ok({ valid: true }),
  [DATA_KEY_OP]: ok({ key_id: 'kek', plaintext_key: KEY32, encrypted_key: 'ZW5j' }),
  [WRAPPED_OP]: ok({ wrapping_key_id: 'wk', wrapped_key: 'd3JhcA==' }),
});

function renderPage() {
  render(withControlPlane(<KMSCryptoToolsPage />));
}

function change(label: string, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

async function click(name: string) {
  await waitFor(() =>
    expect(screen.getByRole('button', { name }).getAttribute('data-capability-enabled')).toBe('true'),
  );
  await act(async () => {
    fireEvent.click(screen.getByRole('button', { name }));
  });
}

describe('KMSCryptoToolsPage', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('reads the backend status on load', async () => {
    const sent = stubControlPlane(routes());
    renderPage();
    expect(await screen.findByText('software')).toBeTruthy();
    expect(screen.getByText('ready')).toBeTruthy();
    expect(sent.some((r) => r.method === 'GET' && r.path === '/api/v1/kms/backend/status')).toBe(true);
  });

  it('hides the last backend status when a refresh fails', async () => {
    const r = routes();
    stubControlPlane(r);
    renderPage();
    expect(await screen.findByText('ready')).toBeTruthy();
    r[STATUS_OP] = refused(400, 'backend offline');
    await click('Refresh');
    expect(await screen.findByText(/backend offline/)).toBeTruthy();
    expect(screen.queryByText('ready')).toBeNull();
    expect(screen.queryByText('software')).toBeNull();
  });

  it('hashes the text through POST /kms/hash and shows the digest in hex', async () => {
    const sent = stubControlPlane(routes());
    renderPage();
    change('Data to hash', 'hello');
    await click('Hash');
    expect(sent).toContainEqual({
      method: 'POST',
      path: '/api/v1/kms/hash',
      body: { data: 'aGVsbG8=', hash: 'SHA256', algorithm: 2 },
    });
    expect((await screen.findByTestId('hash-digest')).textContent).toBe(
      '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824',
    );
  });

  it('offers only the hash algorithms the server honours', async () => {
    stubControlPlane(routes());
    renderPage();
    const select = (await screen.findByLabelText('Hash algorithm')) as HTMLSelectElement;
    expect(Array.from(select.options).map((o) => o.value)).toEqual(['SHA256', 'SHA384', 'SHA512']);
  });

  it('draws random bytes through POST /kms/random', async () => {
    const sent = stubControlPlane(routes());
    renderPage();
    change('Byte count', '3');
    await click('Generate Random');
    expect(sent).toContainEqual({ method: 'POST', path: '/api/v1/kms/random', body: { num_bytes: 3 } });
    expect((await screen.findByTestId('kms-random-bytes')).textContent).toBe('000102');
  });

  it('drops the random bytes when a later draw is refused', async () => {
    const r = routes();
    stubControlPlane(r);
    renderPage();
    change('Byte count', '3');
    await click('Generate Random');
    expect((await screen.findByTestId('kms-random-bytes')).textContent).toBe('000102');
    r[RANDOM_OP] = refused(503, 'entropy source down');
    change('Byte count', '4');
    await click('Generate Random');
    expect((await screen.findByTestId('toast')).textContent).toContain('Random failed');
    expect(screen.queryByTestId('kms-random-bytes')).toBeNull();
  });

  it.each(['0', '1025', '2.5', '-3', ''])('refuses a byte count of %j outside 1..1024 and sends nothing', async (count) => {
    const sent = stubControlPlane(routes());
    renderPage();
    change('Byte count', count);
    const button = screen.getByRole('button', { name: 'Generate Random' }) as HTMLButtonElement;
    // The server offers random: only the count holds the button back.
    await waitFor(() => expect(button.getAttribute('data-capability-enabled')).toBe('true'));
    expect(button.disabled).toBe(true);
    expect(screen.getByTestId('kms-num-bytes-error').textContent).toBe('Enter a whole number of bytes from 1 to 1024');
    await click('Generate Random');
    expect(sent.some((r) => r.path === '/api/v1/kms/random')).toBe(false);
  });

  it('sends a byte count of exactly 1024', async () => {
    const sent = stubControlPlane(routes());
    renderPage();
    change('Byte count', '1024');
    expect(screen.queryByTestId('kms-num-bytes-error')).toBeNull();
    await click('Generate Random');
    expect(sent).toContainEqual({ method: 'POST', path: '/api/v1/kms/random', body: { num_bytes: 1024 } });
  });

  it('hides the random bytes once the byte count changes', async () => {
    stubControlPlane(routes());
    renderPage();
    change('Byte count', '3');
    await click('Generate Random');
    expect((await screen.findByTestId('kms-random-bytes')).textContent).toBe('000102');
    change('Byte count', '16');
    expect(screen.queryByTestId('kms-random-bytes')).toBeNull();
  });

  // The pinned go-quicbaas (v0.12.0-alpha) keys each MAC with a fresh random
  // data key (go-quicbaas#1782), so a verify of a just-computed MAC answers
  // Invalid. HMAC compute and verify stay withheld until the pin bump (#2735).
  it('withholds HMAC compute and verify with the pin bump reason and sends nothing', async () => {
    const sent = stubControlPlane(routes());
    renderPage();
    change('HMAC key name', 'mac-key');
    change('Message', 'hello');
    change('HMAC (base64)', 'bWFj');
    for (const name of ['Compute HMAC', 'Verify HMAC']) {
      const button = screen.getByRole('button', { name }) as HTMLButtonElement;
      expect(button.disabled).toBe(true);
      expect(button.getAttribute('title')).toBe('HMAC waits on the go-quicbaas pin bump (#2735)');
      // The shared capability-gate contract, as for every withheld operation.
      expect(button.getAttribute('data-capability-enabled')).toBe('false');
      expect(button.getAttribute('data-integration-gap')).toBe('true');
      fireEvent.click(button);
    }
    expect(screen.getByTestId('hmac-withheld').textContent).toBe('HMAC waits on the go-quicbaas pin bump (#2735)');
    expect(screen.queryByTestId('hmac-verdict')).toBeNull();
    expect(sent.filter((r) => r.path.startsWith('/api/v1/kms/hmac'))).toEqual([]);
  });

  it('generates a data key through POST /kms/data-keys and shows both keys', async () => {
    const sent = stubControlPlane(routes());
    renderPage();
    change('Key encryption key name', 'kek');
    await click('Generate Data Key');
    expect(sent).toContainEqual({ method: 'POST', path: '/api/v1/kms/data-keys', body: { key_id: 'kek' } });
    expect((await screen.findByTestId('data-key-plaintext')).textContent).toBe(KEY32);
    expect(screen.getByTestId('data-key-encrypted').textContent).toBe('ZW5j');
  });

  it('generates a wrapped data key through POST /kms/data-keys/wrapped', async () => {
    const sent = stubControlPlane(routes());
    renderPage();
    change('Wrapping key name', 'wk');
    await click('Generate Wrapped Key');
    expect(sent).toContainEqual({ method: 'POST', path: '/api/v1/kms/data-keys/wrapped', body: { wrapping_key_id: 'wk' } });
    expect((await screen.findByTestId('wrapped-key')).textContent).toBe('d3JhcA==');
  });

  it.each([
    ['Key encryption key name', 'Generate Data Key', '/api/v1/kms/data-keys', 'key_id'],
    ['Wrapping key name', 'Generate Wrapped Key', '/api/v1/kms/data-keys/wrapped', 'wrapping_key_id'],
  ])('sends the %s exactly as typed, never rewritten', async (label, button, path, field) => {
    const sent = stubControlPlane(routes());
    renderPage();
    change(label, ' kek ');
    await click(button);
    expect(sent).toContainEqual({ method: 'POST', path, body: { [field]: ' kek ' } });
    expect(sent).not.toContainEqual({ method: 'POST', path, body: { [field]: 'kek' } });
  });

  it('hides a data key once the key encryption key name changes', async () => {
    stubControlPlane(routes());
    renderPage();
    change('Key encryption key name', 'kek');
    await click('Generate Data Key');
    expect((await screen.findByTestId('data-key-plaintext')).textContent).toBe(KEY32);
    change('Key encryption key name', 'other-kek');
    expect(screen.queryByTestId('data-key-plaintext')).toBeNull();
    expect(screen.queryByTestId('data-key-encrypted')).toBeNull();
    change('Key encryption key name', 'kek');
    expect(screen.getByTestId('data-key-plaintext').textContent).toBe(KEY32);
  });

  it('drops the data key when a later generation is refused', async () => {
    const r = routes();
    stubControlPlane(r);
    renderPage();
    change('Key encryption key name', 'kek');
    await click('Generate Data Key');
    expect((await screen.findByTestId('data-key-plaintext')).textContent).toBe(KEY32);
    r[DATA_KEY_OP] = refused(403, 'key disabled');
    await click('Generate Data Key');
    expect((await screen.findByTestId('toast')).textContent).toContain('Data key failed');
    expect(screen.queryByTestId('data-key-plaintext')).toBeNull();
    expect(screen.queryByTestId('data-key-encrypted')).toBeNull();
  });

  it('hides a wrapped data key once the wrapping key name changes', async () => {
    stubControlPlane(routes());
    renderPage();
    change('Wrapping key name', 'wk');
    await click('Generate Wrapped Key');
    expect((await screen.findByTestId('wrapped-key')).textContent).toBe('d3JhcA==');
    change('Wrapping key name', 'other-wk');
    expect(screen.queryByTestId('wrapped-key')).toBeNull();
    change('Wrapping key name', 'wk');
    expect(screen.getByTestId('wrapped-key').textContent).toBe('d3JhcA==');
  });

  it('drops the wrapped data key when a later generation is refused', async () => {
    const r = routes();
    stubControlPlane(r);
    renderPage();
    change('Wrapping key name', 'wk');
    await click('Generate Wrapped Key');
    expect((await screen.findByTestId('wrapped-key')).textContent).toBe('d3JhcA==');
    r[WRAPPED_OP] = refused(403, 'key disabled');
    await click('Generate Wrapped Key');
    expect((await screen.findByTestId('toast')).textContent).toContain('Wrapped data key failed');
    expect(screen.queryByTestId('wrapped-key')).toBeNull();
  });

  it('hides the digest once the data or algorithm changes', async () => {
    stubControlPlane(routes());
    renderPage();
    change('Data to hash', 'hello');
    await click('Hash');
    expect(await screen.findByTestId('hash-digest')).toBeTruthy();
    change('Data to hash', 'other');
    expect(screen.queryByTestId('hash-digest')).toBeNull();
    change('Data to hash', 'hello');
    expect(screen.getByTestId('hash-digest')).toBeTruthy();
    change('Hash algorithm', 'SHA384');
    expect(screen.queryByTestId('hash-digest')).toBeNull();
  });

  it('never shows a digest answered late for old data', async () => {
    stubControlPlane(routes());
    const answerFetch = globalThis.fetch;
    let release: () => void = () => undefined;
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input instanceof Request ? input.url : String(input);
      if (url.endsWith('/kms/hash')) await held;
      return answerFetch(input, init);
    });
    renderPage();
    change('Data to hash', 'hello');
    await click('Hash');
    change('Data to hash', 'other');
    await act(async () => {
      release();
      await held;
    });
    await waitFor(() => expect((screen.getByRole('button', { name: 'Hash' }) as HTMLButtonElement).disabled).toBe(false));
    expect(screen.queryByTestId('hash-digest')).toBeNull();
  });

  it('withholds the controls the server does not offer and skips the status read', async () => {
    const sent = stubControlPlane({ ...routes(), [CAPS_PATH]: caps(KMS_OPS) });
    renderPage();
    change('Data to hash', 'hello');
    change('Key encryption key name', 'kek');
    change('Wrapping key name', 'wk');

    // Compute HMAC and Verify HMAC are withheld whatever the server offers
    // (the pin bump test above).
    for (const name of [
      'Refresh',
      'Hash',
      'Generate Random',
      'Generate Data Key',
      'Generate Wrapped Key',
    ]) {
      await waitFor(() => {
        const button = screen.getByRole('button', { name }) as HTMLButtonElement;
        expect(button.getAttribute('data-capability-enabled')).toBe('false');
        expect(button.getAttribute('title')).toBe('not-configured: kms');
        expect(button.disabled).toBe(true);
      });
    }
    expect(sent.filter((r) => r.path.startsWith('/api/v1/kms/'))).toEqual([]);
  });
});
