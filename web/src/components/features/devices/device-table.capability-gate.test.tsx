// #2033 slice 2: the device table's row actions follow the server's
// capabilities: Enable / Disable Device on the lifecycle op the item sends,
// Delete on DELETE /api/v1/devices/{id}.
import type { ReactNode } from 'react';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { stubControlPlane, withControlPlane } from '@/test/control-plane-fetch';
import type { Device } from '@/types/device';
import { DeviceTable } from './device-table';

const caps = vi.hoisted(() => ({ capability: vi.fn() }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({ loading: false, error: undefined, capability: caps.capability }),
}));

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), back: vi.fn() }),
}));

vi.mock('@/components/ui/dropdown-menu', () => ({
  DropdownMenu: ({ children }: { children: ReactNode }) => <div>{children}</div>,
  DropdownMenuTrigger: ({ children }: { children: ReactNode }) => <>{children}</>,
  DropdownMenuContent: ({ children }: { children: ReactNode }) => <div role="menu">{children}</div>,
  DropdownMenuLabel: ({ children }: { children: ReactNode }) => <div>{children}</div>,
  DropdownMenuSeparator: () => <hr />,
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
    // #2033: the click reaches onClick even when disabled, so the handler's
    // own re-check is what keeps a refused item from sending.
    <div role="menuitem" aria-disabled={disabled} title={title} onClick={onClick}>
      {children}
    </div>
  ),
}));

const enableOp = 'POST /api/v1/devices/{id:[0-9]+}/enable';
const disableOp = 'POST /api/v1/devices/{id:[0-9]+}/disable';
const deleteOp = 'DELETE /api/v1/devices/{id:[0-9]+}';
const reason = 'not-configured: device';

function device(overrides: Partial<Device> = {}): Device {
  return {
    id: '7',
    name: 'node-07',
    type: 'physical',
    status: 'online',
    state: 'attested',
    registeredAt: '2026-10-01T00:00:00Z',
    ...overrides,
  };
}

function offOnly(off: string) {
  caps.capability.mockImplementation((op: string) =>
    op === off ? { enabled: false, reason } : { enabled: true },
  );
}

function item(name: string) {
  return screen.getByRole('menuitem', { name });
}

describe('DeviceTable capability gate', () => {
  beforeEach(() => {
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    vi.stubGlobal('confirm', vi.fn(() => true));
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('withholds Disable Device while the disable op is off', async () => {
    offOnly(disableOp);
    const sent = stubControlPlane({});
    render(withControlPlane(<DeviceTable devices={[device()]} />));

    const i = item('Disable Device');
    expect(i.getAttribute('aria-disabled')).toBe('true');
    expect(i.getAttribute('title')).toBe(reason);
    await act(async () => {
      fireEvent.click(i);
    });
    expect(sent.filter((r) => r.method === 'POST')).toEqual([]);
  });

  it('withholds Enable Device while the enable op is off', () => {
    offOnly(enableOp);
    stubControlPlane({});
    render(withControlPlane(<DeviceTable devices={[device({ state: 'suspended', status: 'disabled' })]} />));

    const i = item('Enable Device');
    expect(i.getAttribute('aria-disabled')).toBe('true');
    expect(i.getAttribute('title')).toBe(reason);
  });

  it('withholds Delete while the delete op is off', async () => {
    offOnly(deleteOp);
    const sent = stubControlPlane({});
    render(withControlPlane(<DeviceTable devices={[device()]} />));

    const del = item('Delete');
    expect(del.getAttribute('aria-disabled')).toBe('true');
    expect(del.getAttribute('title')).toBe(reason);
    await act(async () => {
      fireEvent.click(del);
    });
    expect(vi.mocked(confirm)).not.toHaveBeenCalled();
    expect(sent.filter((r) => r.method === 'DELETE')).toEqual([]);
  });

  it('offers every row action when the server does', () => {
    stubControlPlane({});
    render(withControlPlane(<DeviceTable devices={[device()]} />));

    for (const name of ['Disable Device', 'Delete']) {
      const i = item(name);
      expect(i.getAttribute('aria-disabled')).not.toBe('true');
      expect(i.hasAttribute('title')).toBe(false);
    }
  });
});
