import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte';
import EABCredentials from './EABCredentials.svelte';

const active = {
  id: 7,
  key_id: 'kid-seven',
  profile_id: 2,
  tenant_id: 'acme',
  status: 1,
  expires_at: { seconds: 1767225600 },
};

function makeEABBinding() {
  return {
    ListCredentials: vi.fn().mockResolvedValue({ credentials: [active], total: 1 }),
    GetCredential: vi.fn().mockResolvedValue({ ...active, key_id: 'kid-by-id' }),
    GetCredentialByKeyID: vi.fn().mockResolvedValue({ ...active, key_id: 'kid-by-key' }),
    CreateCredential: vi
      .fn()
      .mockResolvedValue({ id: 8, key_id: 'kid-new', hmac_key: 'secret-hmac', status: 1 }),
    ValidateCredential: vi.fn().mockResolvedValue({ valid: false, error_message: 'expired' }),
    RevokeCredential: vi.fn().mockResolvedValue(undefined),
    DeleteCredential: vi.fn().mockResolvedValue(undefined),
    MarkCredentialUsed: vi.fn().mockResolvedValue(undefined),
    GetCredentialQRCode: vi.fn().mockResolvedValue('data:image/png;base64,AAAA'),
    GetEnrollmentURL: vi.fn().mockResolvedValue('https://ca.example/enroll/7'),
    CleanupExpiredCredentials: vi.fn().mockResolvedValue(3),
    Capabilities: vi.fn().mockResolvedValue(ops.map((op) => ({ op, enabled: true }))),
  };
}

const ops = [
  'GET /api/v1/eab/credentials',
  'POST /api/v1/eab/credentials',
  'GET /api/v1/eab/credentials/{id:[0-9]+}',
  'POST /api/v1/eab/credentials/{id:[0-9]+}/revoke',
  'DELETE /api/v1/eab/credentials/{id:[0-9]+}',
  'GET /api/v1/eab/credentials/key/{key}',
  'POST /api/v1/eab/credentials/validate',
  'GET /api/v1/eab/credentials/{id:[0-9]+}/qrcode',
  'GET /api/v1/eab/credentials/{id:[0-9]+}/url',
  'POST /api/v1/eab/credentials/{id:[0-9]+}/used',
  'POST /api/v1/eab/credentials/cleanup',
];

let eab: ReturnType<typeof makeEABBinding>;
let confirmSpy: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  eab = makeEABBinding();
  window.go = { main: { EABBinding: eab } } as unknown as Window['go'];
  confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true);
});

afterEach(() => {
  cleanup();
  confirmSpy.mockRestore();
  delete (window as Partial<Window>).go;
});

async function renderLoaded() {
  render(EABCredentials);
  await screen.findByText('kid-seven');
}

function input(label: string, value: string) {
  return fireEvent.input(screen.getByLabelText(label), { target: { value } });
}

describe('EABCredentials', () => {
  it('lists the credentials on mount and again with the filters', async () => {
    await renderLoaded();
    expect(eab.ListCredentials).toHaveBeenCalledWith('', false);
    expect(screen.getByText('ACTIVE')).toBeTruthy();

    await input('Tenant', 'acme');
    await fireEvent.click(screen.getByLabelText('Active only'));
    await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(eab.ListCredentials).toHaveBeenLastCalledWith('acme', true);
  });

  it('creates a credential and shows its HMAC key once', async () => {
    await renderLoaded();
    await input('Profile ID', '2');
    await input('Credential tenant', 'acme');
    await input('Expires in (seconds)', '3600');
    await input('HMAC key length', '32');
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(eab.CreateCredential).toHaveBeenCalledWith(2, 'acme', 3600, 32);
    expect(await screen.findByText('secret-hmac')).toBeTruthy();
  });

  it('looks a credential up by ID and by key ID', async () => {
    await renderLoaded();
    await input('Credential ID', '7');
    await fireEvent.click(screen.getByRole('button', { name: 'Get by ID' }));
    expect(eab.GetCredential).toHaveBeenCalledWith(7);
    expect(await screen.findByText('kid-by-id')).toBeTruthy();

    await input('Key ID', 'kid-seven');
    await fireEvent.click(screen.getByRole('button', { name: 'Get by key ID' }));
    expect(eab.GetCredentialByKeyID).toHaveBeenCalledWith('kid-seven');
    expect(await screen.findByText('kid-by-key')).toBeTruthy();
  });

  it('validates a key ID and HMAC key and shows the reason', async () => {
    await renderLoaded();
    await input('Validate key ID', 'kid-seven');
    await input('HMAC key', 'hmac');
    await fireEvent.click(screen.getByRole('button', { name: 'Validate' }));
    expect(eab.ValidateCredential).toHaveBeenCalledWith('kid-seven', 'hmac');
    expect(await screen.findByText('Invalid: expired')).toBeTruthy();
  });

  it('cleans up expired credentials for the tenant', async () => {
    await renderLoaded();
    await input('Tenant', 'acme');
    await fireEvent.click(screen.getByRole('button', { name: 'Clean up expired' }));
    expect(eab.CleanupExpiredCredentials).toHaveBeenCalledWith('acme');
    expect(await screen.findByText('Removed 3 expired credentials')).toBeTruthy();
  });

  it('row actions call the binding with the credential ID', async () => {
    await renderLoaded();
    await fireEvent.click(screen.getByRole('button', { name: 'QR code for credential 7' }));
    expect(eab.GetCredentialQRCode).toHaveBeenCalledWith(7, 256);
    const img = (await screen.findByAltText('QR code for credential 7')) as HTMLImageElement;
    expect(img.src).toBe('data:image/png;base64,AAAA');

    await fireEvent.click(screen.getByRole('button', { name: 'Enrollment URL for credential 7' }));
    expect(eab.GetEnrollmentURL).toHaveBeenCalledWith(7, '');
    expect(await screen.findByText('https://ca.example/enroll/7')).toBeTruthy();

    await fireEvent.click(screen.getByRole('button', { name: 'Mark credential 7 used' }));
    expect(eab.MarkCredentialUsed).toHaveBeenCalledWith(7);
    await fireEvent.click(screen.getByRole('button', { name: 'Revoke credential 7' }));
    expect(eab.RevokeCredential).toHaveBeenCalledWith(7, 0);
    await fireEvent.click(screen.getByRole('button', { name: 'Delete credential 7' }));
    expect(eab.DeleteCredential).toHaveBeenCalledWith(7);
  });

  it('clears the shown-once HMAC key on Done', async () => {
    await renderLoaded();
    await input('Profile ID', '2');
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(await screen.findByText('secret-hmac')).toBeTruthy();
    await fireEvent.click(screen.getByRole('button', { name: 'Done' }));
    expect(screen.queryByText('secret-hmac')).toBeNull();
    expect(screen.queryByRole('button', { name: 'Done' })).toBeNull();
  });

  it('creates a credential with no tenant', async () => {
    await renderLoaded();
    await input('Profile ID', '2');
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(eab.CreateCredential).toHaveBeenCalledWith(2, '', 0, 0);
  });

  it('asks before revoke, delete, used and clean up, and stops on no', async () => {
    await renderLoaded();
    confirmSpy.mockReturnValue(false);
    await fireEvent.click(screen.getByRole('button', { name: 'Revoke credential 7' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Delete credential 7' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Mark credential 7 used' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Clean up expired' }));
    expect(confirmSpy).toHaveBeenCalledWith(
      'Revoke EAB credential kid-seven? ACME clients can no longer bind with it.',
    );
    expect(confirmSpy).toHaveBeenCalledWith('Delete EAB credential kid-seven? This cannot be undone.');
    expect(confirmSpy).toHaveBeenCalledWith('Delete the expired EAB credentials of every tenant?');
    expect(eab.RevokeCredential).not.toHaveBeenCalled();
    expect(eab.DeleteCredential).not.toHaveBeenCalled();
    expect(eab.MarkCredentialUsed).not.toHaveBeenCalled();
    expect(eab.CleanupExpiredCredentials).not.toHaveBeenCalled();
  });

  it('clears the notice on the next action', async () => {
    await renderLoaded();
    await fireEvent.click(screen.getByRole('button', { name: 'Clean up expired' }));
    expect(await screen.findByText('Removed 3 expired credentials')).toBeTruthy();
    await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(screen.queryByText('Removed 3 expired credentials')).toBeNull();
  });

  it('disables the refused controls and shows the server reason', async () => {
    eab.Capabilities.mockResolvedValue(
      ops.map((op) =>
        op === 'POST /api/v1/eab/credentials/{id:[0-9]+}/revoke' || op === 'POST /api/v1/eab/credentials'
          ? { op, enabled: false, reason: 'not_configured' }
          : { op, enabled: true },
      ),
    );
    await renderLoaded();
    const revokeBtn = screen.getByRole('button', { name: 'Revoke credential 7' }) as HTMLButtonElement;
    expect(revokeBtn.disabled).toBe(true);
    expect(revokeBtn.title).toBe('not_configured');
    const createBtn = screen.getByRole('button', { name: 'Create' }) as HTMLButtonElement;
    expect(createBtn.disabled).toBe(true);
    const deleteBtn = screen.getByRole('button', { name: 'Delete credential 7' }) as HTMLButtonElement;
    expect(deleteBtn.disabled).toBe(false);
  });

  it('withholds the list when the server refuses it', async () => {
    eab.Capabilities.mockResolvedValue(
      ops.map((op) => ({ op, enabled: false, reason: 'EAB service unavailable on this server' })),
    );
    render(EABCredentials);
    expect(await screen.findByTestId('eab-list-withheld')).toBeTruthy();
    expect(screen.getByText('EAB service unavailable on this server')).toBeTruthy();
    expect(eab.ListCredentials).not.toHaveBeenCalled();
    for (const name of ['Refresh', 'Clean up expired', 'Create', 'Get by ID', 'Get by key ID', 'Validate']) {
      expect((screen.getByRole('button', { name }) as HTMLButtonElement).disabled).toBe(true);
    }
  });

  it('shows the binding error', async () => {
    eab.ListCredentials.mockRejectedValue(new Error('EAB service unavailable'));
    render(EABCredentials);
    expect(await screen.findByText('EAB service unavailable')).toBeTruthy();
  });
});
