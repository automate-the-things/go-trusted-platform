import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import { BMCWebCertCard, certExpiryText } from './bmc-web-cert-card';

// #2033: every op served; the gate itself is bmc-cards.capability-gate.test.tsx.
// #2040: caps(off) also turns those ops off here, so the Gated controls see them off.
const capsOff = vi.hoisted(() => ({ ops: [] as string[] }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: false,
    error: undefined,
    capability: (op: string) =>
      capsOff.ops.includes(op) ? { enabled: false, reason: 'not-configured: bmc' } : { enabled: true },
  }),
}));

// #2040: Replace certificate sends ReplaceWebCertificate through the SDK,
// gated on the capability of its route.
// #2039: the BMC web certificate card reads GetWebCertificate through
// useBMCStatus on the real SDK client, words the days remaining and warns
// under 30 days; a refusal reaches the operator verbatim.

const CERT_PATH = 'GET /api/v1/bmc/42/cert';
const CAPS_PATH = 'GET /api/v1/capabilities';

const REPLACE_PATH = 'PUT /api/v1/bmc/42/cert';
const RESTORE_PATH = 'POST /api/v1/bmc/42/cert/restore';

const RESTORE_OP = 'POST /api/v1/bmc/{profileID:[0-9]+}/cert/restore';
const REPLACE_OP = 'PUT /api/v1/bmc/{profileID:[0-9]+}/cert';
const ENROLL_PATH = 'POST /api/v1/bmc/42/enroll';
const ENROLL_OP = 'POST /api/v1/bmc/{profileID:[0-9]+}/enroll';
const CERT_OPS = [RESTORE_OP, REPLACE_OP, ENROLL_OP];

// Placeholders: the card sends the text as typed; the server parses it.
const CERT_PEM = 'cert-pem-placeholder';
const KEY_PEM = 'key-pem-placeholder';

function fillPEMs() {
  fireEvent.change(screen.getByLabelText('Certificate PEM'), { target: { value: CERT_PEM } });
  fireEvent.change(screen.getByLabelText('Private key PEM'), { target: { value: KEY_PEM } });
}

function caps(off: string[] = []): Answer {
  capsOff.ops = off;
  const capabilities = CERT_OPS.map((op) =>
    off.includes(op)
      ? { op, kind: 'route', enabled: false, reason: 'not-configured: bmc' }
      : { op, kind: 'route', enabled: true },
  );
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.filter((c) => c.enabled).length });
}

function cert(daysRemaining: number): Answer {
  return ok({
    subject: 'CN=bmc.example',
    issuer: 'CN=Example CA',
    serial_number: '0A1B2C',
    not_before: '2026-01-01T00:00:00Z',
    not_after: '2027-01-01T00:00:00Z',
    days_remaining: daysRemaining,
  });
}

async function renderCard(answer: Answer) {
  stubControlPlane({ [CERT_PATH]: answer });
  render(withControlPlane(<BMCWebCertCard profileID="42" />));
}

async function expiryText(): Promise<string> {
  const expiry = await screen.findByTestId('bmc-cert-expiry');
  return expiry.textContent ?? '';
}

describe('BMCWebCertCard', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    capsOff.ops = [];
  });

  it('shows the certificate on mount', async () => {
    await renderCard(cert(90));

    await waitFor(() => {
      const list = within(screen.getByTestId('bmc-web-cert'));
      expect(list.getByText('CN=bmc.example')).toBeDefined();
      expect(list.getByText('CN=Example CA')).toBeDefined();
      expect(list.getByText('0A1B2C')).toBeDefined();
      expect(list.getByText('2027-01-01T00:00:00Z')).toBeDefined();
    });
    expect(await expiryText()).toBe('Expires in 90 days');
    expect(screen.queryByTestId('bmc-cert-warning')).toBeNull();
  });

  it('warns under 30 days', async () => {
    await renderCard(cert(12));

    const warning = await screen.findByTestId('bmc-cert-warning');
    expect(warning.textContent).toContain('expires in fewer than 30 days');
    expect(await expiryText()).toBe('Expires in 12 days');
  });

  it('does not warn at 30 days', async () => {
    await renderCard(cert(30));

    expect(await expiryText()).toBe('Expires in 30 days');
    expect(screen.queryByTestId('bmc-cert-warning')).toBeNull();
  });

  it('says an expired certificate expired', async () => {
    await renderCard(cert(-3));

    const warning = await screen.findByTestId('bmc-cert-warning');
    expect(warning.textContent).toContain('has expired');
    expect(await expiryText()).toBe('Expired 3 days ago');
  });

  it('says a certificate expired earlier today expired', async () => {
    // days_remaining is a whole-day count, so a certificate whose not_after
    // passed a few hours ago still reports 0: expiry comes from not_after.
    await renderCard(
      ok({
        subject: 'CN=bmc.example',
        issuer: 'CN=Example CA',
        serial_number: '0A1B2C',
        not_before: '2026-01-01T00:00:00Z',
        not_after: new Date(Date.now() - 6 * 3600 * 1000).toISOString(),
        days_remaining: 0,
      }),
    );

    const warning = await screen.findByTestId('bmc-cert-warning');
    expect(warning.textContent).toContain('has expired');
    expect(await expiryText()).toBe('Expired today');
  });

  it('shows an unknown profile verbatim', async () => {
    await renderCard(refused(404, 'bmc: profile not found: 42'));

    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('Web certificate unavailable: bmc: profile not found: 42');
    expect(screen.queryByTestId('bmc-web-cert')).toBeNull();
  });

  it('replaces the certificate with the cert and key PEM and re-reads it', async () => {
    // #2040: the server moves the BMC trust (pin, TLSA, enrollment) with the
    // replace or refuses it, so the card offers the write.
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(),
      [CERT_PATH]: cert(90),
      [REPLACE_PATH]: ok({ status: 'web certificate replaced' }),
    });
    render(withControlPlane(<BMCWebCertCard profileID="42" />));
    await screen.findByTestId('bmc-web-cert');
    const replace = screen.getByRole('button', { name: 'Replace certificate' });
    await waitFor(() => expect(replace.getAttribute('data-capability-enabled')).toBe('true'));
    expect(replace).toHaveProperty('disabled', true);

    fillPEMs();
    await waitFor(() => expect(replace).toHaveProperty('disabled', false));
    fireEvent.click(replace);

    expect(await screen.findByTestId('bmc-cert-replaced')).toHaveProperty(
      'textContent',
      'Web certificate replaced: web certificate replaced',
    );
    const puts = sent.filter((r) => r.method === 'PUT');
    expect(puts).toEqual([{ method: 'PUT', path: '/api/v1/bmc/42/cert', body: { cert_pem: CERT_PEM, key_pem: KEY_PEM } }]);
    // The private key leaves the page with the request.
    expect(screen.getByLabelText('Private key PEM')).toHaveProperty('value', '');
    await waitFor(() =>
      expect(sent.filter((r) => r.method === 'GET' && r.path === '/api/v1/bmc/42/cert')).toHaveLength(2),
    );
  });

  it('shows a replace refusal verbatim and keeps the inputs', async () => {
    stubControlPlane({
      [CAPS_PATH]: caps(),
      [CERT_PATH]: cert(90),
      [REPLACE_PATH]: refused(409, 'bmc web certificate trust transition refused'),
    });
    render(withControlPlane(<BMCWebCertCard profileID="42" />));
    await screen.findByTestId('bmc-web-cert');
    const replace = screen.getByRole('button', { name: 'Replace certificate' });
    await waitFor(() => expect(replace.getAttribute('data-capability-enabled')).toBe('true'));

    fillPEMs();
    await waitFor(() => expect(replace).toHaveProperty('disabled', false));
    fireEvent.click(replace);

    const alert = await screen.findByTestId('bmc-cert-replace-error');
    expect(alert.textContent).toBe('Replace refused: bmc web certificate trust transition refused');
    expect(screen.queryByTestId('bmc-cert-replaced')).toBeNull();
    expect(screen.getByLabelText('Certificate PEM')).toHaveProperty('value', CERT_PEM);
  });

  it('keeps Replace certificate disabled while its op is off', async () => {
    const sent = stubControlPlane({ [CAPS_PATH]: caps([REPLACE_OP]), [CERT_PATH]: cert(90) });
    render(withControlPlane(<BMCWebCertCard profileID="42" />));
    await screen.findByTestId('bmc-web-cert');
    const replace = screen.getByRole('button', { name: 'Replace certificate' });
    await waitFor(() => expect(replace.getAttribute('title')).toBe('not-configured: bmc'));

    fillPEMs();
    expect(replace).toHaveProperty('disabled', true);
    fireEvent.click(replace);
    expect(sent.some((r) => r.method === 'PUT')).toBe(false);
  });

  it('enrolls the BMC on the named device after a confirm, shows its steps and re-reads it', async () => {
    // #2040: the enrollment pins the BMC certificate on a device, so the
    // card offers it behind a confirm, apart from the certificate replace.
    const confirm = vi.fn(() => true);
    vi.stubGlobal('confirm', confirm);
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(),
      [CERT_PATH]: cert(90),
      [ENROLL_PATH]: ok({
        device_id: '9',
        endpoint: 'https://bmc.example:443',
        hostname: 'bmc.example',
        pin_spki_sha256: 'spki-hash',
        factory_cert_meta: { subject: 'CN=factory', sha256: 'cert-hash' },
        steps: [
          { name: 'capture', ok: true },
          { name: 'stamp', ok: true, detail: 'device 9' },
        ],
      }),
    });
    render(withControlPlane(<BMCWebCertCard profileID="42" />));
    await screen.findByTestId('bmc-web-cert');
    const enroll = screen.getByRole('button', { name: 'Enroll BMC' });
    await waitFor(() => expect(enroll.getAttribute('data-capability-enabled')).toBe('true'));

    fireEvent.change(screen.getByLabelText('Device ID'), { target: { value: '9' } });
    fireEvent.click(enroll);

    const steps = await screen.findByTestId('bmc-enroll-steps');
    expect(within(steps).getByText('capture: ok')).toBeTruthy();
    expect(within(steps).getByText('stamp: ok (device 9)')).toBeTruthy();
    expect(screen.getByTestId('bmc-enroll-result').textContent).toBe(
      'BMC enrolled on device 9 at https://bmc.example:443 (pinned SPKI SHA-256 spki-hash)',
    );
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(sent.filter((r) => r.method === 'POST')).toEqual([
      { method: 'POST', path: '/api/v1/bmc/42/enroll', body: { device_id: '9' } },
    ]);
    await waitFor(() =>
      expect(sent.filter((r) => r.method === 'GET' && r.path === '/api/v1/bmc/42/cert')).toHaveLength(2),
    );
  });

  it('enrolls the host-enrolled device when no device is named', async () => {
    vi.stubGlobal('confirm', vi.fn(() => true));
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(),
      [CERT_PATH]: cert(90),
      [ENROLL_PATH]: ok({ device_id: '7', endpoint: 'https://bmc', hostname: 'bmc', pin_spki_sha256: 'p', steps: [] }),
    });
    render(withControlPlane(<BMCWebCertCard profileID="42" />));
    await screen.findByTestId('bmc-web-cert');
    const enroll = screen.getByRole('button', { name: 'Enroll BMC' });
    await waitFor(() => expect(enroll.getAttribute('data-capability-enabled')).toBe('true'));

    fireEvent.click(enroll);

    await screen.findByTestId('bmc-enroll-result');
    expect(sent.filter((r) => r.method === 'POST')).toEqual([
      { method: 'POST', path: '/api/v1/bmc/42/enroll', body: {} },
    ]);
  });

  it('sends no enrollment when the confirm is declined', async () => {
    vi.stubGlobal('confirm', vi.fn(() => false));
    const sent = stubControlPlane({ [CAPS_PATH]: caps(), [CERT_PATH]: cert(90) });
    render(withControlPlane(<BMCWebCertCard profileID="42" />));
    await screen.findByTestId('bmc-web-cert');
    const enroll = screen.getByRole('button', { name: 'Enroll BMC' });
    await waitFor(() => expect(enroll.getAttribute('data-capability-enabled')).toBe('true'));

    fireEvent.click(enroll);

    expect(sent.some((r) => r.method !== 'GET')).toBe(false);
    expect(screen.queryByTestId('bmc-enroll-steps')).toBeNull();
  });

  it('shows an enrollment refusal verbatim', async () => {
    vi.stubGlobal('confirm', vi.fn(() => true));
    stubControlPlane({
      [CAPS_PATH]: caps(),
      [CERT_PATH]: cert(90),
      [ENROLL_PATH]: refused(400, 'bmc profile has no enrolled device'),
    });
    render(withControlPlane(<BMCWebCertCard profileID="42" />));
    await screen.findByTestId('bmc-web-cert');
    const enroll = screen.getByRole('button', { name: 'Enroll BMC' });
    await waitFor(() => expect(enroll.getAttribute('data-capability-enabled')).toBe('true'));

    fireEvent.click(enroll);

    const alert = await screen.findByTestId('bmc-enroll-error');
    expect(alert.textContent).toBe('Enrollment refused: bmc profile has no enrolled device');
    expect(screen.queryByTestId('bmc-enroll-result')).toBeNull();
  });

  it('keeps Enroll BMC disabled while its op is off', async () => {
    const confirm = vi.fn(() => true);
    vi.stubGlobal('confirm', confirm);
    const sent = stubControlPlane({ [CAPS_PATH]: caps([ENROLL_OP]), [CERT_PATH]: cert(90) });
    render(withControlPlane(<BMCWebCertCard profileID="42" />));
    await screen.findByTestId('bmc-web-cert');
    const enroll = screen.getByRole('button', { name: 'Enroll BMC' });
    await waitFor(() => expect(enroll.getAttribute('title')).toBe('not-configured: bmc'));

    expect(enroll).toHaveProperty('disabled', true);
    fireEvent.click(enroll);
    expect(confirm).not.toHaveBeenCalled();
    expect(sent.some((r) => r.method === 'POST')).toBe(false);
  });

  it('restores the factory certificate after a confirm, shows its steps and re-reads it', async () => {
    // #2040: the restore pins the restored certificate on the profile's
    // enrolled device, so the card offers it behind a confirm.
    const confirm = vi.fn(() => true);
    vi.stubGlobal('confirm', confirm);
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(),
      [CERT_PATH]: cert(90),
      [RESTORE_PATH]: ok({
        device_id: '9',
        endpoint: 'https://bmc.example:443',
        hostname: 'bmc.example',
        new_cert_meta: {
          subject: 'CN=factory',
          issuer: 'CN=factory',
          serial_number: '01',
          not_before: '2026-01-01T00:00:00Z',
          not_after: '2036-01-01T00:00:00Z',
          spki_sha256: 'spki-hash',
          sha256: 'cert-hash',
          captured_at: '2026-12-07T00:00:00Z',
        },
        steps: [
          { name: 'restore', ok: true },
          { name: 'pin', ok: true, detail: 'device 9' },
        ],
      }),
    });
    render(withControlPlane(<BMCWebCertCard profileID="42" />));
    await screen.findByTestId('bmc-web-cert');
    const restore = screen.getByRole('button', { name: 'Restore factory certificate' });
    await waitFor(() => expect(restore.getAttribute('data-capability-enabled')).toBe('true'));

    fireEvent.click(restore);

    const steps = await screen.findByTestId('bmc-restore-steps');
    expect(within(steps).getByText('restore: ok')).toBeTruthy();
    expect(within(steps).getByText('pin: ok (device 9)')).toBeTruthy();
    expect(screen.getByTestId('bmc-restore-result').textContent).toBe(
      'Factory certificate restored on device 9: CN=factory (SHA-256 cert-hash)',
    );
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(sent.filter((r) => r.method === 'POST')).toEqual([
      { method: 'POST', path: '/api/v1/bmc/42/cert/restore', body: {} },
    ]);
    await waitFor(() =>
      expect(sent.filter((r) => r.method === 'GET' && r.path === '/api/v1/bmc/42/cert')).toHaveLength(2),
    );
  });

  it('sends no restore when the confirm is declined', async () => {
    vi.stubGlobal('confirm', vi.fn(() => false));
    const sent = stubControlPlane({ [CAPS_PATH]: caps(), [CERT_PATH]: cert(90) });
    render(withControlPlane(<BMCWebCertCard profileID="42" />));
    await screen.findByTestId('bmc-web-cert');
    const restore = screen.getByRole('button', { name: 'Restore factory certificate' });
    await waitFor(() => expect(restore.getAttribute('data-capability-enabled')).toBe('true'));

    fireEvent.click(restore);

    expect(sent.some((r) => r.method !== 'GET')).toBe(false);
    expect(screen.queryByTestId('bmc-restore-steps')).toBeNull();
  });

  it('shows a restore refusal verbatim', async () => {
    vi.stubGlobal('confirm', vi.fn(() => true));
    stubControlPlane({
      [CAPS_PATH]: caps(),
      [CERT_PATH]: cert(90),
      [RESTORE_PATH]: refused(409, 'bmc profile has no enrolled device'),
    });
    render(withControlPlane(<BMCWebCertCard profileID="42" />));
    await screen.findByTestId('bmc-web-cert');
    const restore = screen.getByRole('button', { name: 'Restore factory certificate' });
    await waitFor(() => expect(restore.getAttribute('data-capability-enabled')).toBe('true'));

    fireEvent.click(restore);

    const alert = await screen.findByTestId('bmc-restore-error');
    expect(alert.textContent).toBe('Restore refused: bmc profile has no enrolled device');
    expect(screen.queryByTestId('bmc-restore-result')).toBeNull();
  });

  it('keeps Restore factory certificate disabled while its op is off', async () => {
    const confirm = vi.fn(() => true);
    vi.stubGlobal('confirm', confirm);
    const sent = stubControlPlane({ [CAPS_PATH]: caps([RESTORE_OP]), [CERT_PATH]: cert(90) });
    render(withControlPlane(<BMCWebCertCard profileID="42" />));
    await screen.findByTestId('bmc-web-cert');
    const restore = screen.getByRole('button', { name: 'Restore factory certificate' });
    await waitFor(() => expect(restore.getAttribute('title')).toBe('not-configured: bmc'));

    expect(restore).toHaveProperty('disabled', true);
    fireEvent.click(restore);
    expect(confirm).not.toHaveBeenCalled();
    expect(sent.some((r) => r.method === 'POST')).toBe(false);
  });

  it('words the expiry', () => {
    expect(certExpiryText(0)).toBe('Expires today');
    expect(certExpiryText(1)).toBe('Expires in 1 day');
    expect(certExpiryText(45)).toBe('Expires in 45 days');
    expect(certExpiryText(-1)).toBe('Expired 1 day ago');
  });
});
