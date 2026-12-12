// #2033 slice 2: the device profiles page reads the capability gate. With the
// list op off the server reason shows in place of the table and the list is
// never requested; Create Profile and Duplicate follow POST, Edit Profile
// follows PUT, Delete follows DELETE.
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import type { ReactNode } from 'react';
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
  service: { listProfiles: vi.fn(), createProfile: vi.fn(), deleteProfile: vi.fn() },
}));

vi.mock('next/navigation', () => ({ useRouter: () => ({ push }) }));
vi.mock('next/link', () => ({
  default: ({ children }: { children: ReactNode }) => <>{children}</>,
}));
vi.mock('@/components/features/devices/device-profile-lookup', () => ({ DeviceProfileLookup: () => null }));
vi.mock('@/components/features/devices/device-profile-edit-dialog', () => ({
  DeviceProfileEditDialog: ({ open }: { open: boolean }) => (open ? <div role="dialog" /> : null),
}));
vi.mock('@/components/features/devices/device-profile-assign-dialog', () => ({ DeviceProfileAssignDialog: () => null }));
vi.mock('@/hooks', async () => {
  const sdk = await import('trusted-platform-sdk');
  return {
    useApi: sdk.useApi,
    useMutation: sdk.useMutation,
    useDevice: () => service,
    useToast: () => ({ toast }),
  };
});
vi.mock('@/components/ui/dropdown-menu', () => ({
  DropdownMenu: ({ children }: { children: ReactNode }) => <div>{children}</div>,
  DropdownMenuTrigger: ({ children }: { children: ReactNode }) => <>{children}</>,
  DropdownMenuContent: ({ children }: { children: ReactNode }) => <div>{children}</div>,
  DropdownMenuLabel: ({ children }: { children: ReactNode }) => <span>{children}</span>,
  DropdownMenuSeparator: () => null,
  DropdownMenuItem: ({
    children,
    disabled,
    title,
    onClick,
  }: {
    children: ReactNode;
    disabled?: boolean;
    title?: string;
    onClick?: () => void;
  }) => (
    // #2033: like the real item, a disabled one still runs its onClick, so
    // the page's own re-check is what keeps a refused item from sending.
    <div role="menuitem" aria-disabled={disabled ? 'true' : 'false'} title={title} onClick={onClick}>
      {children}
    </div>
  ),
}));

import DeviceProfilesPage from './page';

const listOp = 'GET /api/v1/device/profiles';
const createOp = 'POST /api/v1/device/profiles';
const updateOp = 'PUT /api/v1/device/profiles/{id:[0-9]+}';
const deleteOp = 'DELETE /api/v1/device/profiles/{id:[0-9]+}';
const reason = 'not-configured: device';

function offOnly(off: string) {
  caps.capability.mockImplementation((op: string) =>
    op === off ? { enabled: false, reason } : { enabled: true },
  );
}

function button(name: string) {
  return screen.getByRole('button', { name }) as HTMLButtonElement;
}

function item(name: string) {
  return screen.getByRole('menuitem', { name });
}

async function renderLoaded() {
  render(<DeviceProfilesPage />);
  await screen.findByText('prof-one');
}

describe('DeviceProfilesPage capability gate', () => {
  beforeEach(() => {
    caps.loading = false;
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    for (const fn of [toast, push, service.listProfiles, service.createProfile, service.deleteProfile]) {
      fn.mockReset();
    }
    service.listProfiles.mockResolvedValue({
      data: { profiles: [{ id: '3', name: 'prof-one', role: 'server', updated_at: '2026-01-01T00:00:00Z' }] },
    });
    vi.spyOn(window, 'confirm').mockReturnValue(true);
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('shows the reason in place of the table and lists nothing when the list op is off', async () => {
    offOnly(listOp);
    render(<DeviceProfilesPage />);

    expect(screen.getByTestId('profiles-not-enabled').textContent).toContain(reason);
    await new Promise((r) => setTimeout(r, 0));
    expect(service.listProfiles).not.toHaveBeenCalled();
    expect(screen.queryByText('prof-one')).toBeNull();
    const refresh = button('Refresh');
    expect(refresh.disabled).toBe(true);
    expect(refresh.getAttribute('title')).toBe(reason);
  });

  it('lists nothing while the capabilities load', async () => {
    caps.loading = true;
    caps.capability.mockImplementation(() => ({ enabled: false, reason: 'loading' }));
    render(<DeviceProfilesPage />);

    await new Promise((r) => setTimeout(r, 0));
    expect(service.listProfiles).not.toHaveBeenCalled();
    expect(screen.queryByTestId('profiles-not-enabled')).toBeNull();
  });

  it('withholds Create Profile and Duplicate while the create op is off', async () => {
    offOnly(createOp);
    await renderLoaded();

    const add = button('Create Profile');
    expect(add.disabled).toBe(true);
    expect(add.getAttribute('title')).toBe(reason);
    const dup = item('Duplicate');
    expect(dup.getAttribute('aria-disabled')).toBe('true');
    expect(dup.getAttribute('title')).toBe(reason);
    fireEvent.click(dup);
    expect(service.createProfile).not.toHaveBeenCalled();
  });

  it('withholds Edit Profile while the update op is off', async () => {
    offOnly(updateOp);
    await renderLoaded();

    const edit = item('Edit Profile');
    expect(edit.getAttribute('aria-disabled')).toBe('true');
    expect(edit.getAttribute('title')).toBe(reason);
    fireEvent.click(edit);
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('withholds Delete while the delete op is off', async () => {
    offOnly(deleteOp);
    await renderLoaded();

    const del = item('Delete');
    expect(del.getAttribute('aria-disabled')).toBe('true');
    expect(del.getAttribute('title')).toBe(reason);
    fireEvent.click(del);
    expect(window.confirm).not.toHaveBeenCalled();
    expect(service.deleteProfile).not.toHaveBeenCalled();
  });

  it('offers every control when the server does', async () => {
    await renderLoaded();

    expect(screen.queryByTestId('profiles-not-enabled')).toBeNull();
    await waitFor(() => expect(button('Refresh').disabled).toBe(false));
    expect(button('Create Profile').disabled).toBe(false);
    for (const name of ['Edit Profile', 'Duplicate', 'Delete']) {
      const i = item(name);
      expect(i.getAttribute('aria-disabled')).toBe('false');
      expect(i.hasAttribute('title')).toBe(false);
    }
  });
});
