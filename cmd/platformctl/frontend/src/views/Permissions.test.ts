import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte';
import Permissions from './Permissions.svelte';

function makeIAMBinding() {
  return {
    CheckPermission: vi.fn().mockResolvedValue({
      allowed: true,
      matchedPolicy: 'admins-read',
      reason: 'allowed by policy admins-read',
    }),
  };
}

let iamBinding: ReturnType<typeof makeIAMBinding>;

beforeEach(() => {
  iamBinding = makeIAMBinding();
  window.go = {
    main: { IAMBinding: iamBinding },
  } as unknown as Window['go'];
});

afterEach(() => {
  cleanup();
  delete (window as Partial<Window>).go;
});

async function fill(tenant: string, subject: string, action: string, resource: string) {
  await fireEvent.input(screen.getByLabelText('Tenant ID'), { target: { value: tenant } });
  await fireEvent.input(screen.getByLabelText('Subject ID'), { target: { value: subject } });
  await fireEvent.input(screen.getByLabelText('Action'), { target: { value: action } });
  await fireEvent.input(screen.getByLabelText('Resource'), { target: { value: resource } });
}

describe('Permissions', () => {
  it('checks a permission through CheckPermission and shows the allow decision', async () => {
    render(Permissions);
    await fill('t-1', 'u-1', 'read', 'devices/d-1');
    await fireEvent.click(screen.getByRole('button', { name: 'Check' }));
    const decision = await screen.findByRole('region', { name: 'Permission decision' });
    expect(iamBinding.CheckPermission).toHaveBeenCalledWith('t-1', 'u-1', 'read', 'devices/d-1');
    expect(within(decision).getByText('Allowed')).toBeTruthy();
    expect(within(decision).getByText('admins-read')).toBeTruthy();
    expect(within(decision).getByText('allowed by policy admins-read')).toBeTruthy();
  });

  it('shows Denied when the response leaves allowed unset', async () => {
    // protojson drops a false bool, so a deny arrives without `allowed`.
    iamBinding.CheckPermission.mockResolvedValue({ reason: 'no matching policy' });
    render(Permissions);
    await fill('', 'u-1', 'delete', 'devices/d-1');
    await fireEvent.click(screen.getByRole('button', { name: 'Check' }));
    const decision = await screen.findByRole('region', { name: 'Permission decision' });
    expect(iamBinding.CheckPermission).toHaveBeenCalledWith('', 'u-1', 'delete', 'devices/d-1');
    expect(within(decision).getByText('Denied')).toBeTruthy();
    expect(within(decision).getByText('no matching policy')).toBeTruthy();
  });

  it('disables Check until subject, action and resource are entered', async () => {
    render(Permissions);
    const check = screen.getByRole('button', { name: 'Check' }) as HTMLButtonElement;
    expect(check.disabled).toBe(true);
    await fill('t-1', 'u-1', 'read', '');
    expect(check.disabled).toBe(true);
    await fireEvent.click(check);
    expect(iamBinding.CheckPermission).not.toHaveBeenCalled();
  });

  it('shows the binding error from a failed check and no decision', async () => {
    iamBinding.CheckPermission.mockRejectedValue(new Error('not connected'));
    render(Permissions);
    await fill('t-1', 'u-1', 'read', 'devices/d-1');
    await fireEvent.click(screen.getByRole('button', { name: 'Check' }));
    expect(await screen.findByText('not connected')).toBeTruthy();
    expect(screen.queryByRole('region', { name: 'Permission decision' })).toBeNull();
  });
});
