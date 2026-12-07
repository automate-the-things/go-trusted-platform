import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte';
import InvitationDetails from './InvitationDetails.svelte';

function makeInvitationBinding() {
  return {
    GetInvitation: vi.fn().mockResolvedValue({
      invitation: {
        id: '7',
        tenantId: 'acme',
        email: 'ada@example.com',
        role: 'operator',
        status: 'INVITATION_STATUS_PENDING',
        expiresAt: '2026-12-31T00:00:00Z',
      },
    }),
  };
}

let invitationBinding: ReturnType<typeof makeInvitationBinding>;

beforeEach(() => {
  invitationBinding = makeInvitationBinding();
  window.go = {
    main: { InvitationBinding: invitationBinding },
  } as unknown as Window['go'];
});

afterEach(() => {
  cleanup();
  delete (window as Partial<Window>).go;
});

async function lookUp(id: string) {
  render(InvitationDetails);
  await fireEvent.input(screen.getByLabelText('Invitation ID'), { target: { value: id } });
  await fireEvent.click(screen.getByRole('button', { name: 'Look up' }));
}

describe('InvitationDetails', () => {
  it('reads the invitation by its id through GetInvitation', async () => {
    await lookUp('7');
    expect(await screen.findByText('ada@example.com')).toBeTruthy();
    expect(invitationBinding.GetInvitation).toHaveBeenCalledWith(7);
    expect(screen.getByText('operator')).toBeTruthy();
    expect(screen.getByText('acme')).toBeTruthy();
    expect(screen.getByText('Pending')).toBeTruthy();
  });

  it('shows the server error instead of an invitation', async () => {
    invitationBinding.GetInvitation.mockRejectedValue(new Error('invitation not found'));
    await lookUp('9');
    expect(await screen.findByText('invitation not found')).toBeTruthy();
    expect(screen.queryByText('ada@example.com')).toBeNull();
  });

  it('asks for a positive whole id before calling the binding', async () => {
    await lookUp('abc');
    expect(await screen.findByText('Enter a positive invitation ID')).toBeTruthy();
    expect(invitationBinding.GetInvitation).not.toHaveBeenCalled();
  });
});
