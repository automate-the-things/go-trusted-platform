import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte';
import BMC from './BMC.svelte';

function makeBMCBinding() {
  const action = vi.fn().mockResolvedValue({
    previousState: 'BMC_POWER_STATE_OFF',
    currentState: 'BMC_POWER_STATE_ON',
  });
  return {
    PowerOn: action,
    PowerOff: vi.fn().mockResolvedValue({
      previousState: 'BMC_POWER_STATE_ON',
      currentState: 'BMC_POWER_STATE_OFF',
    }),
    PowerReset: vi.fn().mockResolvedValue({ currentState: 'BMC_POWER_STATE_ON' }),
    PowerCycle: vi.fn().mockResolvedValue({ currentState: 'BMC_POWER_STATE_ON' }),
    PowerStatus: vi.fn().mockResolvedValue({ state: 'BMC_POWER_STATE_OFF' }),
  };
}

let bmcBinding: ReturnType<typeof makeBMCBinding>;

beforeEach(() => {
  bmcBinding = makeBMCBinding();
  window.go = {
    main: { BMCBinding: bmcBinding },
  } as unknown as Window['go'];
});

afterEach(() => {
  cleanup();
  delete (window as Partial<Window>).go;
});

async function loadProfile(id: string) {
  render(BMC);
  await fireEvent.input(screen.getByLabelText('Profile ID'), { target: { value: id } });
  await fireEvent.click(screen.getByRole('button', { name: 'Load' }));
  await screen.findByText('OFF');
}

describe('BMC power', () => {
  it('reads the power state of the chosen profile', async () => {
    await loadProfile('7');
    expect(bmcBinding.PowerStatus).toHaveBeenCalledWith(7);
  });

  it('disables the power actions until a profile is loaded', () => {
    render(BMC);
    for (const name of ['Power On', 'Power Off', 'Reset', 'Cycle']) {
      expect((screen.getByRole('button', { name }) as HTMLButtonElement).disabled).toBe(true);
    }
  });

  it('Power On calls PowerOn and shows the new state', async () => {
    await loadProfile('7');
    await fireEvent.click(screen.getByRole('button', { name: 'Power On' }));
    expect(bmcBinding.PowerOn).toHaveBeenCalledWith(7);
    expect(await screen.findByText('ON')).toBeTruthy();
  });

  it('Power Off, Reset and Cycle call their binding', async () => {
    await loadProfile('3');
    await fireEvent.click(screen.getByRole('button', { name: 'Power Off' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Reset' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Cycle' }));
    expect(bmcBinding.PowerOff).toHaveBeenCalledWith(3);
    expect(bmcBinding.PowerReset).toHaveBeenCalledWith(3);
    expect(bmcBinding.PowerCycle).toHaveBeenCalledWith(3);
  });

  it('shows the binding error', async () => {
    bmcBinding.PowerStatus.mockRejectedValue(new Error('profile 9 has no BMC'));
    render(BMC);
    await fireEvent.input(screen.getByLabelText('Profile ID'), { target: { value: '9' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Load' }));
    expect(await screen.findByText('profile 9 has no BMC')).toBeTruthy();
  });

  it('refuses a profile ID that is not a positive integer', async () => {
    render(BMC);
    await fireEvent.input(screen.getByLabelText('Profile ID'), { target: { value: 'abc' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Load' }));
    expect(await screen.findByText('Profile ID must be a positive integer')).toBeTruthy();
    expect(bmcBinding.PowerStatus).not.toHaveBeenCalled();
  });
});
