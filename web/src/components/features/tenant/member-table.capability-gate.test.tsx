// #2033 slice 4: the member table's role control follows the tenant role
// assign op and its Remove Member action the tenant user delete op.
import type { ReactNode } from 'react';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type { Member } from '@/types/tenant';
import { MemberTable } from './member-table';

// The row menu renders its items inline; an item passes on what Gated sets.
vi.mock('@/components/ui/dropdown-menu', () => ({
  DropdownMenu: ({ children }: { children: ReactNode }) => <div>{children}</div>,
  DropdownMenuTrigger: ({ children }: { children: ReactNode }) => <>{children}</>,
  DropdownMenuContent: ({ children }: { children: ReactNode }) => <div role="menu">{children}</div>,
  DropdownMenuLabel: ({ children }: { children: ReactNode }) => <div>{children}</div>,
  DropdownMenuSeparator: () => <hr />,
  DropdownMenuItem: ({
    children,
    onClick,
    className: _className,
    ...rest
  }: {
    children: ReactNode;
    onClick?: () => void;
    className?: string;
  }) => (
    <div role="menuitem" onClick={onClick} {...rest}>
      {children}
    </div>
  ),
}));

const caps = vi.hoisted(() => ({ capability: vi.fn() }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({ loading: false, error: undefined, capability: caps.capability }),
}));

const roleOp = 'POST /api/v1/iam/tenants/{tenant}/users/{id}/roles/{role}';
const removeOp = 'DELETE /api/v1/iam/tenants/{tenant}/users/{id}';
const reason = 'not-configured: iam';

const members: Member[] = [
  {
    id: 'm1',
    userId: 'user-m1',
    user: { id: 'user-m1', email: 'm1@example.com', name: 'Ada Lovelace' },
    role: 'member',
    joinedAt: '2025-03-05T12:00:00Z',
  },
];

function offOnly(off: string) {
  caps.capability.mockImplementation((op: string) =>
    op === off ? { enabled: false, reason } : { enabled: true },
  );
}

function renderTable() {
  const onRoleChange = vi.fn().mockResolvedValue(undefined);
  const onRemove = vi.fn().mockResolvedValue(undefined);
  render(<MemberTable members={members} onRoleChange={onRoleChange} onRemove={onRemove} isLoading={false} />);
  return { onRoleChange, onRemove };
}

function roleControl() {
  return screen.getByRole('combobox', { name: 'Select role' }) as HTMLButtonElement;
}

function removeItem() {
  return screen.getByRole('menuitem', { name: /Remove Member/ });
}

describe('MemberTable capability gate', () => {
  beforeEach(() => {
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    vi.stubGlobal('confirm', vi.fn(() => true));
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('withholds the role control while the role assign op is off', () => {
    offOnly(roleOp);
    renderTable();

    const role = roleControl();
    expect(role.disabled).toBe(true);
    expect(role.getAttribute('title')).toBe(reason);
    expect(role.getAttribute('data-capability-op')).toBe(roleOp);
  });

  it('withholds Remove Member while the user delete op is off', () => {
    offOnly(removeOp);
    const { onRemove } = renderTable();

    const remove = removeItem();
    expect(remove.getAttribute('data-capability-op')).toBe(removeOp);
    expect(remove.getAttribute('data-capability-enabled')).toBe('false');
    expect(remove.getAttribute('title')).toBe(reason);
    fireEvent.click(remove);
    expect(onRemove).not.toHaveBeenCalled();
  });

  it('offers both controls when the server serves them', () => {
    const { onRemove } = renderTable();

    const role = roleControl();
    expect(role.disabled).toBe(false);
    expect(role.getAttribute('data-capability-op')).toBe(roleOp);
    const remove = removeItem();
    expect(remove.getAttribute('data-capability-enabled')).toBe('true');
    fireEvent.click(remove);
    expect(onRemove).toHaveBeenCalledWith('m1');
  });
});
