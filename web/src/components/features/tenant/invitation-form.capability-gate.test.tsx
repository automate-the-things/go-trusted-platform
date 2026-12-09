// #2033 slice 4: the invitation form's submit follows the invitation create
// op; opening the dialog is not gated.
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { InvitationForm } from './invitation-form';

const caps = vi.hoisted(() => ({ capability: vi.fn() }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({ loading: false, error: undefined, capability: caps.capability }),
}));

const inviteOp = 'POST /api/v1/invitations';
const reason = 'not-configured: invitations';

function openAndFill() {
  render(<InvitationForm onSubmit={onSubmit} roles={['admin']} />);
  fireEvent.click(screen.getByRole('button', { name: 'Send Invitation' }));
  fireEvent.change(screen.getByLabelText('Email Address'), { target: { value: 'a@example.com' } });
  return document.querySelector(`[data-capability-op="${inviteOp}"]`) as HTMLButtonElement | null;
}

const onSubmit = vi.fn();

describe('InvitationForm capability gate', () => {
  beforeEach(() => {
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    onSubmit.mockReset();
    onSubmit.mockResolvedValue(undefined);
  });

  afterEach(() => {
    cleanup();
  });

  it('withholds the submit while the invitation create op is off', () => {
    caps.capability.mockImplementation((op: string) =>
      op === inviteOp ? { enabled: false, reason } : { enabled: true },
    );
    const submit = openAndFill();

    expect(submit).not.toBeNull();
    expect(submit!.disabled).toBe(true);
    expect(submit!.getAttribute('title')).toBe(reason);
    fireEvent.click(submit!);
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it('offers the submit when the server serves the op', () => {
    const submit = openAndFill();

    expect(submit).not.toBeNull();
    expect(submit!.disabled).toBe(false);
    expect(submit!.hasAttribute('title')).toBe(false);
  });
});
