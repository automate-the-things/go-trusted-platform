import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import type { ReactNode } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';

// #2049 slice 5: the profiles page row menu offers Assign to device and
// Unassign from device, each gated on its server route; unassign goes
// through the SDK DeviceService unassignProfileFromDevice and refetches.

vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }), usePathname: () => '/devices/profiles' }));
vi.mock('next/link', () => ({
  default: ({ href, children }: { href: string; children: ReactNode }) => <a href={href}>{children}</a>,
}));
vi.mock('@/components/features/devices/device-profile-lookup', () => ({ DeviceProfileLookup: () => null }));
vi.mock('@/components/features/devices/device-profile-edit-dialog', () => ({ DeviceProfileEditDialog: () => null }));
vi.mock('@/components/features/devices/device-profile-assign-dialog', () => ({
  DeviceProfileAssignDialog: ({ profile }: { profile: { name?: string } | null }) =>
    profile ? <div data-testid="assign-dialog">{profile.name}</div> : null,
}));

// Radix DropdownMenu needs pointer events jsdom lacks; render items inline,
// passing through what Gated puts on them.
vi.mock('@/components/ui/dropdown-menu', () => ({
  DropdownMenu: ({ children }: { children: ReactNode }) => <div>{children}</div>,
  DropdownMenuTrigger: ({ children }: { children: ReactNode }) => <>{children}</>,
  DropdownMenuContent: ({ children }: { children: ReactNode }) => <div>{children}</div>,
  DropdownMenuLabel: ({ children }: { children: ReactNode }) => <span>{children}</span>,
  DropdownMenuSeparator: () => null,
  // #2033: like the real item, a disabled one still runs its onClick, so the
  // page's own re-check is what keeps a refused item from acting.
  DropdownMenuItem: ({ children, ...rest }: { children: ReactNode }) => (
    <div role="menuitem" {...rest}>
      {children}
    </div>
  ),
}));

import DeviceProfilesPage from './page';

const OP_ASSIGN = 'POST /api/v1/device/profiles/{id:[0-9]+}/assign';
const OP_UNASSIGN = 'POST /api/v1/device/profiles/{id:[0-9]+}/unassign';

const PROFILE = { id: '7', name: 'Edge Box', model: 'RPi4', role: 'edge', assigned: true };
const UNASSIGNED = { id: '8', name: 'Spare Box', model: 'RPi4', role: 'edge' };

function caps(off: string[] = []): Answer {
  // The page lists profiles only once the server serves the list op (#2033).
  const capabilities = [
    'GET /api/v1/device/profiles',
    'POST /api/v1/device/profiles',
    'PUT /api/v1/device/profiles/{id:[0-9]+}',
    'DELETE /api/v1/device/profiles/{id:[0-9]+}',
    OP_ASSIGN,
    OP_UNASSIGN,
  ].map((op) =>
    off.includes(op)
      ? { op, kind: 'route', enabled: false, reason: 'not-configured: device' }
      : { op, kind: 'route', enabled: true }
  );
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.filter((c) => c.enabled).length });
}

function routes(overrides: Record<string, Answer> = {}): Record<string, Answer> {
  return {
    'GET /api/v1/capabilities': caps(),
    'GET /api/v1/device/profiles': ok({ profiles: [PROFILE], total: 1 }),
    ...overrides,
  };
}

function item(name: string): HTMLElement {
  const tr = screen.getByText('Edge Box').closest('tr');
  if (!tr) throw new Error('no row for Edge Box');
  const el = within(tr).getByText(name).closest<HTMLElement>('[role="menuitem"]');
  if (!el) throw new Error(`no menu item ${name}`);
  return el;
}

async function renderLoaded() {
  render(withControlPlane(<DeviceProfilesPage />));
  await screen.findByText('Edge Box');
}

describe('DeviceProfilesPage: assign and unassign', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('hides Assign and Unassign without their capabilities', async () => {
    const sent = stubControlPlane(routes({ 'GET /api/v1/capabilities': caps([OP_ASSIGN, OP_UNASSIGN]) }));
    await renderLoaded();

    // Gated withholds a control (disabled, with the server's reason); it never removes it.
    await waitFor(() => expect(item('Assign to device').getAttribute('data-capability-enabled')).toBe('false'));
    for (const name of ['Assign to device', 'Unassign from device']) {
      expect(item(name).hasAttribute('disabled')).toBe(true);
      expect(item(name).getAttribute('title')).toBe('not-configured: device');
    }
    expect(sent.some((r) => r.method === 'POST')).toBe(false);
  });

  it('opens no assign dialog from a withheld Assign item', async () => {
    stubControlPlane(routes({ 'GET /api/v1/capabilities': caps([OP_ASSIGN]) }));
    await renderLoaded();
    await waitFor(() => expect(item('Assign to device').getAttribute('data-capability-enabled')).toBe('false'));

    // #2033: a disabled menu item still runs its onClick; the page re-checks.
    fireEvent.click(item('Assign to device'));
    expect(screen.queryByTestId('assign-dialog')).toBeNull();
  });

  it('sends no unassign from a withheld Unassign item', async () => {
    vi.stubGlobal('confirm', vi.fn(() => true));
    const sent = stubControlPlane(routes({ 'GET /api/v1/capabilities': caps([OP_UNASSIGN]) }));
    await renderLoaded();
    await waitFor(() => expect(item('Unassign from device').getAttribute('data-capability-enabled')).toBe('false'));

    await act(async () => {
      fireEvent.click(item('Unassign from device'));
    });
    expect(sent.some((r) => r.method === 'POST')).toBe(false);
  });

  it('opens the assign dialog for the row', async () => {
    stubControlPlane(routes());
    await renderLoaded();
    await waitFor(() => expect(item('Assign to device').getAttribute('data-capability-enabled')).toBe('true'));
    fireEvent.click(item('Assign to device'));
    expect((await screen.findByTestId('assign-dialog')).textContent).toBe('Edge Box');
  });

  it('offers Unassign only on the row with an assigned device', async () => {
    stubControlPlane(routes({ 'GET /api/v1/device/profiles': ok({ profiles: [PROFILE, UNASSIGNED], total: 2 }) }));
    await renderLoaded();
    await screen.findByText('Spare Box');

    const assignedRow = screen.getByText('Edge Box').closest('tr');
    const spareRow = screen.getByText('Spare Box').closest('tr');
    if (!assignedRow || !spareRow) throw new Error('missing profile rows');
    expect(within(assignedRow).queryByText('Unassign from device')).not.toBeNull();
    expect(within(spareRow).queryByText('Unassign from device')).toBeNull();
    expect(within(spareRow).queryByText('Assign to device')).not.toBeNull();
  });

  it('unassigns a confirmed profile through its unassign path and refetches', async () => {
    vi.stubGlobal('confirm', vi.fn(() => true));
    const sent = stubControlPlane(routes({ 'POST /api/v1/device/profiles/7/unassign': ok({ profile: PROFILE }) }));
    await renderLoaded();
    await waitFor(() => expect(item('Unassign from device').hasAttribute('disabled')).toBe(false));
    await act(async () => {
      fireEvent.click(item('Unassign from device'));
    });

    await waitFor(() =>
      expect(sent.some((r) => r.method === 'POST' && r.path === '/api/v1/device/profiles/7/unassign')).toBe(true)
    );
    await waitFor(() =>
      expect(sent.filter((r) => r.method === 'GET' && r.path === '/api/v1/device/profiles').length).toBe(2)
    );
  });

  it('does not unassign when the confirmation is declined', async () => {
    vi.stubGlobal('confirm', vi.fn(() => false));
    const sent = stubControlPlane(routes());
    await renderLoaded();
    await waitFor(() => expect(item('Unassign from device').hasAttribute('disabled')).toBe(false));
    fireEvent.click(item('Unassign from device'));
    expect(sent.some((r) => r.method === 'POST')).toBe(false);
  });

  it('shows a refused unassign as the server message', async () => {
    vi.stubGlobal('confirm', vi.fn(() => true));
    stubControlPlane(routes({ 'POST /api/v1/device/profiles/7/unassign': refused(404, 'profile has no device') }));
    await renderLoaded();
    await waitFor(() => expect(item('Unassign from device').hasAttribute('disabled')).toBe(false));
    await act(async () => {
      fireEvent.click(item('Unassign from device'));
    });

    const toast = await screen.findByTestId('toast');
    expect(toast.getAttribute('data-variant')).toBe('destructive');
    expect(toast.textContent).toContain('profile has no device');
  });
});
