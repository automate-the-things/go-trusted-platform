import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import TPMAdminPage from './page';

// The TPM admin page drives the real SDK client through the stubbed fetch
// (#2068): it reads the TPM capabilities and platform attributes on load,
// provisions the TPM (EK and SRK) with the owner password only, clears it with
// the lockout password only after the confirm dialog, and shows and creates the
// attestation key (the IAK is not deletable, so no Delete AK). Every control
// is gated on the server's capabilities listing, and a read whose op is off
// is never sent.

const TPM_CAPS_PATH = 'GET /api/v1/tpm/capabilities';
const PLATFORM_PATH = 'GET /api/v1/tpm/platform';
const PROVISION_PATH = 'POST /api/v1/tpm/provision';
const CLEAR_PATH = 'POST /api/v1/tpm/clear';
const GET_AK_PATH = 'GET /api/v1/tpm/ak';
const CREATE_AK_PATH = 'POST /api/v1/tpm/ak';
const DELETE_AK_PATH = 'DELETE /api/v1/tpm/ak';
const CREATE_EK_PATH = 'POST /api/v1/tpm/ek';
const DELETE_EK_PATH = 'DELETE /api/v1/tpm/ek';
const CREATE_SRK_PATH = 'POST /api/v1/tpm/srk';
const DELETE_SRK_PATH = 'DELETE /api/v1/tpm/srk';
const IMPORT_EK_CERT_PATH = 'POST /api/v1/tpm/ek/certificate';
const CAPS_PATH = 'GET /api/v1/capabilities';
const FIXTURE = 'fixture';
const OWNER_VALUE = [FIXTURE, 'owner'].join('-');
const LOCKOUT_VALUE = [FIXTURE, 'lockout'].join('-');

const TPM_OPS = [TPM_CAPS_PATH, PLATFORM_PATH, PROVISION_PATH, CLEAR_PATH, GET_AK_PATH, CREATE_AK_PATH, DELETE_AK_PATH, CREATE_EK_PATH, DELETE_EK_PATH, CREATE_SRK_PATH, DELETE_SRK_PATH, IMPORT_EK_CERT_PATH];

// The server's capabilities listing: every admin op enabled except those in off.
function caps(off: string[] = []): Answer {
  const capabilities = TPM_OPS.map((op) =>
    off.includes(op)
      ? { op, kind: 'route', enabled: false, reason: 'not-configured: tpm' }
      : { op, kind: 'route', enabled: true },
  );
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.filter((c) => c.enabled).length });
}

const tpmCaps = ok({ algorithms: ['TPM_ALG_RSA', 'TPM_ALG_ECC'], commands: ['TPM2_Quote'], eccCurves: ['TPM_ECC_NIST_P256'] });
const platform = ok({
  device: '/dev/tpmrm0',
  isFips: true,
  pcrExtended: false,
  canSeal: true,
  isSimulator: false,
  manufacturer: 'IFX',
  ek: { handle: 2164326401, algorithm: 'RSA' },
});
const ak = ok({ publicKey: 'cHVi', handle: 2164326402, algorithm: 'KEY_ALGORITHM_ECDSA_P256', name: 'YWtu' });

function allRoutes(extra: Record<string, Answer> = {}): Record<string, Answer> {
  return {
    [CAPS_PATH]: caps(),
    [TPM_CAPS_PATH]: tpmCaps,
    [PLATFORM_PATH]: platform,
    [GET_AK_PATH]: ak,
    ...extra,
  };
}

function renderPage() {
  render(withControlPlane(<TPMAdminPage />));
}

async function click(name: string) {
  await act(async () => {
    fireEvent.click(screen.getByRole('button', { name }));
  });
}

// waitEnabled waits for the capabilities listing to enable the button.
async function waitEnabled(name: string) {
  await waitFor(() =>
    expect(screen.getByRole('button', { name }).getAttribute('data-capability-enabled')).toBe('true'),
  );
}

describe('TPMAdminPage', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('shows the TPM capabilities and platform attributes read on load', async () => {
    const sent = stubControlPlane(allRoutes());
    renderPage();

    expect(await screen.findByText('TPM_ALG_ECC')).toBeTruthy();
    expect(screen.getByText('TPM2_Quote')).toBeTruthy();
    expect(screen.getByText('TPM_ECC_NIST_P256')).toBeTruthy();
    expect(await screen.findByText('/dev/tpmrm0')).toBeTruthy();
    expect(screen.getByText('IFX')).toBeTruthy();
    expect(screen.getByTestId('platform-fips').textContent).toBe('yes');
    expect(sent.some((r) => r.method === 'GET' && r.path === '/api/v1/tpm/capabilities')).toBe(true);
    expect(sent.some((r) => r.method === 'GET' && r.path === '/api/v1/tpm/platform')).toBe(true);
  });

  it('provisions the TPM (EK and SRK) with the owner password only', async () => {
    const sent = stubControlPlane(allRoutes({ [PROVISION_PATH]: ok({ status: 'TPM_STATUS_SUCCESS' }) }));
    renderPage();

    // The server always creates the EK and SRK: the page offers no key choice it would ignore.
    expect(screen.queryByLabelText('Create SRK')).toBeNull();
    fireEvent.change(screen.getByLabelText('Owner password'), { target: { value: OWNER_VALUE } });
    await waitEnabled('Provision');
    await click('Provision');

    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'POST',
        path: '/api/v1/tpm/provision',
        body: { ownerPassword: OWNER_VALUE },
      }),
    );
    const body = sent.find((r) => r.path === '/api/v1/tpm/provision')?.body as Record<string, unknown>;
    for (const key of ['createEk', 'createSrk', 'createAk']) {
      expect(body).not.toHaveProperty(key);
    }
  });

  it('clears the TPM with the lockout password, not the owner password, only after the confirm dialog', async () => {
    const sent = stubControlPlane(allRoutes({ [CLEAR_PATH]: ok({ status: 'TPM_STATUS_SUCCESS' }) }));
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
    renderPage();

    fireEvent.change(screen.getByLabelText('Owner password'), { target: { value: OWNER_VALUE } });
    fireEvent.change(screen.getByLabelText('Lockout password'), { target: { value: LOCKOUT_VALUE } });
    await waitEnabled('Clear');
    await click('Clear');
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(sent.some((r) => r.path === '/api/v1/tpm/clear')).toBe(false);

    confirm.mockReturnValue(true);
    await click('Clear');
    // TPMClearRequest.owner_password is the wire field the server reads as the lockout auth.
    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'POST',
        path: '/api/v1/tpm/clear',
        body: { ownerPassword: LOCKOUT_VALUE, confirm: true },
      }),
    );
    for (const r of sent.filter((s) => s.path === '/api/v1/tpm/clear')) {
      expect(JSON.stringify(r.body)).not.toContain(OWNER_VALUE);
    }
  });

  it('clears the TPM with an empty lockout password even when an owner password is typed', async () => {
    const sent = stubControlPlane(allRoutes({ [CLEAR_PATH]: ok({ status: 'TPM_STATUS_SUCCESS' }) }));
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    renderPage();

    fireEvent.change(screen.getByLabelText('Owner password'), { target: { value: OWNER_VALUE } });
    expect((screen.getByLabelText('Lockout password') as HTMLInputElement).value).toBe('');
    await waitEnabled('Clear');
    await click('Clear');
    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'POST',
        path: '/api/v1/tpm/clear',
        body: { ownerPassword: '', confirm: true },
      }),
    );
  });

  it('creates a persistent AK through POST /tpm/ak', async () => {
    const sent = stubControlPlane(allRoutes({ [CREATE_AK_PATH]: ok({ status: 'TPM_STATUS_SUCCESS', handle: 2164326403 }) }));
    renderPage();

    // CreateAK always persists the AK at its configured handle: no Persistent choice.
    expect(screen.queryByLabelText('Persistent')).toBeNull();
    await waitEnabled('Create AK');
    await click('Create AK');

    await waitFor(() =>
      expect(sent).toContainEqual(
        expect.objectContaining({ method: 'POST', path: '/api/v1/tpm/ak', body: expect.anything() }),
      ),
    );
    const body = sent.find((r) => r.method === 'POST' && r.path === '/api/v1/tpm/ak')?.body as Record<string, unknown>;
    expect(body).not.toHaveProperty('persistent');
  });

  it('creates the EK through POST /tpm/ek only after the confirm dialog, and shows its handle', async () => {
    const sent = stubControlPlane(allRoutes({ [CREATE_EK_PATH]: ok({ status: 'TPM_STATUS_SUCCESS', handle: 2164326401 }) }));
    const confirm = vi.spyOn(window, 'confirm').mockReturnValueOnce(false).mockReturnValueOnce(true);
    renderPage();

    await waitEnabled('Create EK');
    await click('Create EK');
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(sent.some((r) => r.method === 'POST' && r.path === '/api/v1/tpm/ek')).toBe(false);

    await click('Create EK');
    await waitFor(() =>
      expect(sent).toContainEqual(expect.objectContaining({ method: 'POST', path: '/api/v1/tpm/ek' })),
    );
    expect((await screen.findByTestId('ek-created-handle')).textContent).toBe('0x81010001');
  });

  it('deletes the platform EK by its handle through DELETE /tpm/ek only after the confirm dialog', async () => {
    const sent = stubControlPlane(allRoutes({ [DELETE_EK_PATH]: ok({ status: 'TPM_STATUS_SUCCESS' }) }));
    const confirm = vi.spyOn(window, 'confirm').mockReturnValueOnce(false).mockReturnValueOnce(true);
    renderPage();

    expect((await screen.findByTestId('platform-ek-handle')).textContent).toBe('0x81010001');
    await waitEnabled('Delete EK');
    await click('Delete EK');
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(sent.some((r) => r.method === 'DELETE' && r.path === '/api/v1/tpm/ek')).toBe(false);

    await click('Delete EK');
    await waitFor(() =>
      expect(sent).toContainEqual(
        expect.objectContaining({ method: 'DELETE', path: '/api/v1/tpm/ek', body: expect.objectContaining({ handle: 2164326401 }) }),
      ),
    );
  });

  it('imports a PEM EK certificate through POST /tpm/ek/certificate only after the confirm dialog', async () => {
    const pem = ['-----BEGIN CERTIFICATE-----', 'AQID', '-----END CERTIFICATE-----'].join('\n');
    const sent = stubControlPlane(allRoutes({ [IMPORT_EK_CERT_PATH]: ok({ status: 'TPM_STATUS_SUCCESS' }) }));
    const confirm = vi.spyOn(window, 'confirm').mockReturnValueOnce(false).mockReturnValueOnce(true);
    renderPage();

    await waitFor(() => expect(screen.getByRole('button', { name: 'Import EK certificate' })).toBeTruthy());
    expect((screen.getByRole('button', { name: 'Import EK certificate' }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(screen.getByLabelText('EK certificate'), { target: { value: pem } });
    await waitEnabled('Import EK certificate');
    await click('Import EK certificate');
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(sent.some((r) => r.method === 'POST' && r.path === '/api/v1/tpm/ek/certificate')).toBe(false);

    await click('Import EK certificate');
    await waitFor(() =>
      expect(sent).toContainEqual(
        expect.objectContaining({
          method: 'POST',
          path: '/api/v1/tpm/ek/certificate',
          body: { certificate: btoa(pem), format: 'PEM' },
        }),
      ),
    );
  });

  it('imports a base64 DER EK certificate as DER, whitespace dropped', async () => {
    const sent = stubControlPlane(allRoutes({ [IMPORT_EK_CERT_PATH]: ok({ status: 'TPM_STATUS_SUCCESS' }) }));
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    renderPage();

    await waitFor(() => expect(screen.getByLabelText('EK certificate')).toBeTruthy());
    fireEvent.change(screen.getByLabelText('EK certificate'), { target: { value: ' AQ\nID ' } });
    await waitEnabled('Import EK certificate');
    await click('Import EK certificate');
    await waitFor(() =>
      expect(sent).toContainEqual(
        expect.objectContaining({
          method: 'POST',
          path: '/api/v1/tpm/ek/certificate',
          body: { certificate: 'AQID', format: 'DER' },
        }),
      ),
    );
  });

  it('creates the SRK through POST /tpm/srk only after the confirm dialog, and shows its handle', async () => {
    const sent = stubControlPlane(allRoutes({ [CREATE_SRK_PATH]: ok({ status: 'TPM_STATUS_SUCCESS', handle: 2164260865 }) }));
    const confirm = vi.spyOn(window, 'confirm').mockReturnValueOnce(false).mockReturnValueOnce(true);
    renderPage();

    await waitEnabled('Create SRK');
    await click('Create SRK');
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(sent.some((r) => r.method === 'POST' && r.path === '/api/v1/tpm/srk')).toBe(false);

    await click('Create SRK');
    await waitFor(() =>
      expect(sent).toContainEqual(expect.objectContaining({ method: 'POST', path: '/api/v1/tpm/srk' })),
    );
    expect((await screen.findByTestId('srk-created-handle')).textContent).toBe('0x81000001');
  });

  it('deletes the platform SRK by its handle through DELETE /tpm/srk only after the confirm dialog', async () => {
    const withSRK = ok({ ...(platform.body as { payload: Record<string, unknown> }).payload, srk: { handle: 2164260865, algorithm: 'RSA' } });
    const sent = stubControlPlane(allRoutes({ [PLATFORM_PATH]: withSRK, [DELETE_SRK_PATH]: ok({ status: 'TPM_STATUS_SUCCESS' }) }));
    const confirm = vi.spyOn(window, 'confirm').mockReturnValueOnce(false).mockReturnValueOnce(true);
    renderPage();

    expect((await screen.findByTestId('platform-srk-handle')).textContent).toBe('0x81000001');
    await waitEnabled('Delete SRK');
    await click('Delete SRK');
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(sent.some((r) => r.method === 'DELETE' && r.path === '/api/v1/tpm/srk')).toBe(false);

    await click('Delete SRK');
    await waitFor(() =>
      expect(sent).toContainEqual(
        expect.objectContaining({ method: 'DELETE', path: '/api/v1/tpm/srk', body: expect.objectContaining({ handle: 2164260865 }) }),
      ),
    );
  });

  it('keeps Delete SRK disabled while the platform reports no SRK', async () => {
    stubControlPlane(allRoutes());
    renderPage();

    await waitEnabled('Create SRK');
    expect((screen.getByRole('button', { name: 'Delete SRK' }) as HTMLButtonElement).disabled).toBe(true);
  });

  it('offers no Delete AK and says the IAK is not deletable', async () => {
    const sent = stubControlPlane(allRoutes());
    renderPage();

    expect((await screen.findByTestId('ak-handle')).textContent).toBe('0x81010002');
    expect(screen.queryByRole('button', { name: 'Delete AK' })).toBeNull();
    expect(screen.getByTestId('ak-not-deletable').textContent).toContain('TPM-resident');
    expect(sent.some((r) => r.method === 'DELETE' && r.path === '/api/v1/tpm/ak')).toBe(false);
  });

  it('drops the erased AK after Clear when the AK read answers 404', async () => {
    const routes = allRoutes({ [CLEAR_PATH]: ok({ status: 'TPM_STATUS_SUCCESS' }) });
    stubControlPlane(routes);
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    renderPage();

    await waitFor(() => expect(screen.getByTestId('ak-handle').textContent).toBe('0x81010002'));
    // The Clear erased the IAK: the refresh's AK read now answers NotFound.
    routes[GET_AK_PATH] = refused(404, 'IAK not found in the TPM');
    await waitEnabled('Clear');
    await click('Clear');

    await waitFor(() => expect(screen.getByTestId('ak-error').textContent).toContain('IAK not found'));
    expect(screen.queryByTestId('ak-handle')).toBeNull();
  });

  it('drops the erased EK and SRK handles after Clear when the platform read is refused', async () => {
    const routes = allRoutes({ [CLEAR_PATH]: ok({ status: 'TPM_STATUS_SUCCESS' }) });
    stubControlPlane(routes);
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    renderPage();

    await waitFor(() => expect(screen.getByTestId('platform-ek-handle').textContent).toBe('0x81010001'));
    // The Clear erased the EK and SRK; the refresh's platform read now fails.
    routes[PLATFORM_PATH] = refused(412, 'TPM platform read failed');
    await waitEnabled('Clear');
    await click('Clear');

    await waitFor(() => expect(screen.getByTestId('platform-error').textContent).toContain('TPM platform read failed'));
    expect(screen.queryByTestId('platform-ek-handle')).toBeNull();
    expect(screen.queryByTestId('platform-srk-handle')).toBeNull();
  });

  it('keeps the post-Clear platform and AK when a pre-Clear read answers after them', async () => {
    const routes = allRoutes({ [CLEAR_PATH]: ok({ status: 'TPM_STATUS_SUCCESS' }) });
    stubControlPlane(routes);
    // Hold the answers of the load's platform and AK reads (sent before the
    // Clear) until the post-Clear reads have answered.
    const stubbed = globalThis.fetch;
    let release: () => void = () => {};
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    const holding = new Set(['/api/v1/tpm/platform', '/api/v1/tpm/ak']);
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      const answer = await stubbed(input, init);
      const path = new URL(input instanceof Request ? input.url : String(input)).pathname;
      if ((init?.method ?? 'GET').toUpperCase() === 'GET' && holding.delete(path)) {
        await held;
      }
      return answer;
    });
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    renderPage();

    await waitFor(() => expect(holding.size).toBe(0));
    // After the Clear the platform has no EK or SRK and the AK read answers NotFound.
    routes[PLATFORM_PATH] = ok({ device: '/dev/tpmrm0', isFips: true, isSimulator: false });
    routes[GET_AK_PATH] = refused(404, 'IAK not found in the TPM');
    await waitEnabled('Clear');
    await click('Clear');
    await waitFor(() => expect(screen.getByTestId('platform-ek-handle').textContent).toBe('-'));
    await waitFor(() => expect(screen.getByTestId('ak-error').textContent).toContain('IAK not found'));

    await act(async () => {
      release();
      await held;
    });
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    expect(screen.getByTestId('platform-ek-handle').textContent).toBe('-');
    expect(screen.getByTestId('platform-srk-handle').textContent).toBe('-');
    expect(screen.queryByTestId('ak-handle')).toBeNull();
    expect(screen.getByTestId('ak-error').textContent).toContain('IAK not found');
  });

  it("shows the server's refusal of the capabilities read", async () => {
    stubControlPlane(allRoutes({ [TPM_CAPS_PATH]: refused(503, 'no TPM') }));
    renderPage();

    expect((await screen.findByTestId('capabilities-error')).textContent).toContain('no TPM');
  });

  it('withholds the controls and reads the server does not offer', async () => {
    const sent = stubControlPlane(allRoutes({ [CAPS_PATH]: caps(TPM_OPS) }));
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true);
    renderPage();

    for (const name of ['Refresh', 'Provision', 'Clear', 'Create AK', 'Create EK', 'Delete EK', 'Create SRK', 'Delete SRK', 'Import EK certificate']) {
      await waitFor(() => {
        const button = screen.getByRole('button', { name }) as HTMLButtonElement;
        expect(button.getAttribute('data-capability-enabled')).toBe('false');
        expect(button.getAttribute('title')).toBe('not-configured: tpm');
        expect(button.disabled).toBe(true);
      });
      await click(name);
    }

    expect(sent.some((r) => r.path.startsWith('/api/v1/tpm/'))).toBe(false);
    expect(confirm).not.toHaveBeenCalled();
  });
});
