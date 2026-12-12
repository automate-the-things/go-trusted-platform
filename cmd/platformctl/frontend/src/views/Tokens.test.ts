import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte';
import Tokens from './Tokens.svelte';

function makeIAMBinding() {
  return {
    VerifyToken: vi.fn().mockResolvedValue({
      valid: true,
      userId: 'u-1',
      tenantId: 't-1',
      scopes: ['devices:read', 'devices:write'],
      // protojson renders an int64 as a string.
      expiresAt: '1893456000',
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

async function enter(token: string) {
  await fireEvent.input(screen.getByLabelText('Token'), { target: { value: token } });
}

describe('Tokens', () => {
  it('verifies a token through VerifyToken and shows its claims', async () => {
    render(Tokens);
    await enter('  tok-abc  ');
    await fireEvent.click(screen.getByRole('button', { name: 'Verify' }));
    const result = await screen.findByRole('region', { name: 'Token verification' });
    expect(iamBinding.VerifyToken).toHaveBeenCalledWith('tok-abc');
    expect(within(result).getByText('Valid')).toBeTruthy();
    expect(within(result).getByText('u-1')).toBeTruthy();
    expect(within(result).getByText('t-1')).toBeTruthy();
    expect(within(result).getByText('devices:read, devices:write')).toBeTruthy();
    expect(within(result).getByText(new Date(1893456000 * 1000).toISOString())).toBeTruthy();
  });

  it('shows Invalid and the reason when the response leaves valid unset', async () => {
    // protojson drops a false bool, so a rejected token arrives without `valid`.
    iamBinding.VerifyToken.mockResolvedValue({ reason: 'expired' });
    render(Tokens);
    await enter('tok-old');
    await fireEvent.click(screen.getByRole('button', { name: 'Verify' }));
    const result = await screen.findByRole('region', { name: 'Token verification' });
    expect(within(result).getByText('Invalid')).toBeTruthy();
    expect(within(result).getByText('expired')).toBeTruthy();
    expect(within(result).queryByText('User')).toBeNull();
  });

  it('disables Verify until a token is entered', async () => {
    render(Tokens);
    const verify = screen.getByRole('button', { name: 'Verify' }) as HTMLButtonElement;
    expect(verify.disabled).toBe(true);
    await enter('   ');
    expect(verify.disabled).toBe(true);
    await fireEvent.click(verify);
    expect(iamBinding.VerifyToken).not.toHaveBeenCalled();
  });

  it('shows the binding error from a failed verify and no result', async () => {
    iamBinding.VerifyToken.mockRejectedValue(new Error('not connected'));
    render(Tokens);
    await enter('tok-abc');
    await fireEvent.click(screen.getByRole('button', { name: 'Verify' }));
    expect(await screen.findByText('not connected')).toBeTruthy();
    expect(screen.queryByRole('region', { name: 'Token verification' })).toBeNull();
  });
});
