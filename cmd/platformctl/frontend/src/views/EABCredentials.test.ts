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
  };
}

let eab: ReturnType<typeof makeEABBinding>;

beforeEach(() => {
  eab = makeEABBinding();
  window.go = { main: { EABBinding: eab } } as unknown as Window['go'];
});

afterEach(() => {
  cleanup();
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
    expect(eab.GetCredentialQRCode).toHaveBeenCalledWith(7, 0);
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

  it('shows the binding error', async () => {
    eab.ListCredentials.mockRejectedValue(new Error('EAB service unavailable'));
    render(EABCredentials);
    expect(await screen.findByText('EAB service unavailable')).toBeTruthy();
  });
});
