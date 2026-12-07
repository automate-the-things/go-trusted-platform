import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte';
import Groups from './Groups.svelte';

function makeIAMBinding() {
  return {
    CreateGroup: vi.fn().mockResolvedValue({
      group: { id: 'g-1', tenantId: 't-1', name: 'Operators', description: 'on call' },
    }),
    GetGroup: vi.fn().mockResolvedValue({
      group: {
        id: 'g-1',
        tenantId: 't-1',
        name: 'Operators',
        description: 'on call',
        members: ['u-1', 'u-2'],
      },
    }),
    UpdateGroup: vi.fn().mockResolvedValue({
      group: { id: 'g-1', tenantId: 't-1', name: 'Operators', description: 'nights' },
    }),
    AddGroupMember: vi.fn().mockResolvedValue({ status: { code: 0 } }),
    RemoveGroupMember: vi.fn().mockResolvedValue({ status: { code: 0 } }),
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

async function type(label: string, value: string) {
  await fireEvent.input(screen.getByLabelText(label), { target: { value } });
}

describe('Groups', () => {
  it('creates a group through CreateGroup and shows it', async () => {
    render(Groups);
    await type('Tenant ID', 't-1');
    await type('Group ID', 'g-1');
    await type('Name', 'Operators');
    await type('Description', 'on call');
    await fireEvent.click(screen.getByRole('button', { name: 'Create group' }));
    const group = await screen.findByRole('region', { name: 'Group' });
    expect(iamBinding.CreateGroup).toHaveBeenCalledWith('t-1', 'g-1', 'Operators', 'on call');
    expect(within(group).getByText('g-1')).toBeTruthy();
    expect(within(group).getByText('Operators')).toBeTruthy();
    expect(within(group).getByText('on call')).toBeTruthy();
  });

  it('disables Create group until a name is entered', async () => {
    render(Groups);
    const create = screen.getByRole('button', { name: 'Create group' }) as HTMLButtonElement;
    expect(create.disabled).toBe(true);
    await type('Group ID', 'g-1');
    await fireEvent.click(create);
    expect(iamBinding.CreateGroup).not.toHaveBeenCalled();
  });

  it('shows a group and its members through GetGroup', async () => {
    render(Groups);
    await type('Tenant ID', 't-1');
    await type('Group ID', 'g-1');
    await fireEvent.click(screen.getByRole('button', { name: 'Show group' }));
    const group = await screen.findByRole('region', { name: 'Group' });
    expect(iamBinding.GetGroup).toHaveBeenCalledWith('t-1', 'g-1');
    expect(within(group).getByText('Operators')).toBeTruthy();
    expect(within(group).getByText('u-1, u-2')).toBeTruthy();
  });

  it('shows why the member list is missing', async () => {
    iamBinding.GetGroup.mockResolvedValue({
      group: { id: 'g-1', name: 'Operators', membersUnavailable: 'member lookup failed' },
    });
    render(Groups);
    await type('Group ID', 'g-1');
    await fireEvent.click(screen.getByRole('button', { name: 'Show group' }));
    const group = await screen.findByRole('region', { name: 'Group' });
    expect(within(group).getByText('member lookup failed')).toBeTruthy();
  });

  it('disables Show group until a group ID is entered', async () => {
    render(Groups);
    const show = screen.getByRole('button', { name: 'Show group' }) as HTMLButtonElement;
    expect(show.disabled).toBe(true);
    await fireEvent.click(show);
    expect(iamBinding.GetGroup).not.toHaveBeenCalled();
  });

  it('edits a group description through UpdateGroup and shows the result', async () => {
    render(Groups);
    await type('Tenant ID', 't-1');
    await type('Group ID', 'g-1');
    await type('Description', 'nights');
    await fireEvent.click(screen.getByRole('button', { name: 'Update group' }));
    const group = await screen.findByRole('region', { name: 'Group' });
    // An empty name leaves the group's name as it is.
    expect(iamBinding.UpdateGroup).toHaveBeenCalledWith('t-1', 'g-1', '', 'nights');
    expect(within(group).getByText('nights')).toBeTruthy();
    expect(within(group).getByText('Operators')).toBeTruthy();
  });

  it('disables Update group until a group ID is entered', async () => {
    render(Groups);
    const update = screen.getByRole('button', { name: 'Update group' }) as HTMLButtonElement;
    expect(update.disabled).toBe(true);
    await type('Description', 'nights');
    await fireEvent.click(update);
    expect(iamBinding.UpdateGroup).not.toHaveBeenCalled();
  });

  it('shows the binding error from a failed update and no group', async () => {
    iamBinding.UpdateGroup.mockRejectedValue(new Error('group not found'));
    render(Groups);
    await type('Group ID', 'g-9');
    await fireEvent.click(screen.getByRole('button', { name: 'Update group' }));
    expect(await screen.findByText('group not found')).toBeTruthy();
    expect(screen.queryByRole('region', { name: 'Group' })).toBeNull();
  });

  it('adds a member through AddGroupMember and shows the group again', async () => {
    render(Groups);
    await type('Tenant ID', 't-1');
    await type('Group ID', 'g-1');
    await type('User ID', 'u-2');
    await fireEvent.click(screen.getByRole('button', { name: 'Add member' }));
    const group = await screen.findByRole('region', { name: 'Group' });
    expect(iamBinding.AddGroupMember).toHaveBeenCalledWith('t-1', 'g-1', 'u-2');
    expect(iamBinding.GetGroup).toHaveBeenCalledWith('t-1', 'g-1');
    expect(within(group).getByText('u-1, u-2')).toBeTruthy();
  });

  it('removes a member through RemoveGroupMember and shows the group again', async () => {
    iamBinding.GetGroup.mockResolvedValue({
      group: { id: 'g-1', tenantId: 't-1', name: 'Operators', members: ['u-1'] },
    });
    render(Groups);
    await type('Tenant ID', 't-1');
    await type('Group ID', 'g-1');
    await type('User ID', 'u-2');
    await fireEvent.click(screen.getByRole('button', { name: 'Remove member' }));
    const group = await screen.findByRole('region', { name: 'Group' });
    expect(iamBinding.RemoveGroupMember).toHaveBeenCalledWith('t-1', 'g-1', 'u-2');
    expect(within(group).getByText('u-1')).toBeTruthy();
  });

  it('disables Add member and Remove member until a group ID and a user ID are entered', async () => {
    render(Groups);
    const add = screen.getByRole('button', { name: 'Add member' }) as HTMLButtonElement;
    const remove = screen.getByRole('button', { name: 'Remove member' }) as HTMLButtonElement;
    expect(add.disabled).toBe(true);
    expect(remove.disabled).toBe(true);
    await type('Group ID', 'g-1');
    expect(add.disabled).toBe(true);
    await fireEvent.click(add);
    await fireEvent.click(remove);
    expect(iamBinding.AddGroupMember).not.toHaveBeenCalled();
    expect(iamBinding.RemoveGroupMember).not.toHaveBeenCalled();
    await type('User ID', 'u-2');
    expect(add.disabled).toBe(false);
    expect(remove.disabled).toBe(false);
  });

  it('shows the binding error from a failed member change and does not reread the group', async () => {
    iamBinding.AddGroupMember.mockRejectedValue(new Error('user not found'));
    render(Groups);
    await type('Group ID', 'g-1');
    await type('User ID', 'u-9');
    await fireEvent.click(screen.getByRole('button', { name: 'Add member' }));
    expect(await screen.findByText('user not found')).toBeTruthy();
    expect(iamBinding.GetGroup).not.toHaveBeenCalled();
    expect(screen.queryByRole('region', { name: 'Group' })).toBeNull();
  });

  it('shows the binding error from a failed lookup and no group', async () => {
    iamBinding.GetGroup.mockRejectedValue(new Error('group not found'));
    render(Groups);
    await type('Group ID', 'g-9');
    await fireEvent.click(screen.getByRole('button', { name: 'Show group' }));
    expect(await screen.findByText('group not found')).toBeTruthy();
    expect(screen.queryByRole('region', { name: 'Group' })).toBeNull();
  });
});
