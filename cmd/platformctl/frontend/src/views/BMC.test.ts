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
    GetBootDevice: vi.fn().mockResolvedValue({ device: 'BMC_BOOT_DEVICE_DISK' }),
    SetBootDevice: vi.fn().mockResolvedValue({ device: 'BMC_BOOT_DEVICE_PXE' }),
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

describe('BMC boot device', () => {
  it('reads the boot device of the loaded profile', async () => {
    await loadProfile('7');
    expect(bmcBinding.GetBootDevice).toHaveBeenCalledWith(7);
    await vi.waitFor(() =>
      expect(screen.getByTestId('bmc-boot-device').textContent).toBe('DISK'),
    );
  });

  it('disables Set boot device until a profile is loaded', () => {
    render(BMC);
    const button = screen.getByRole('button', { name: 'Set boot device' }) as HTMLButtonElement;
    expect(button.disabled).toBe(true);
  });

  it('sets the chosen boot device, persistent when asked', async () => {
    await loadProfile('7');
    await fireEvent.change(screen.getByLabelText('Next boot device'), {
      target: { value: 'BMC_BOOT_DEVICE_PXE' },
    });
    await fireEvent.click(screen.getByLabelText('Persistent'));
    await fireEvent.click(screen.getByRole('button', { name: 'Set boot device' }));
    expect(bmcBinding.SetBootDevice).toHaveBeenCalledWith(7, 'BMC_BOOT_DEVICE_PXE', true);
    await vi.waitFor(() =>
      expect(screen.getByTestId('bmc-boot-device').textContent).toBe('PXE'),
    );
  });

  it('shows the error when setting the boot device fails', async () => {
    bmcBinding.SetBootDevice.mockRejectedValue(new Error('boot device refused'));
    await loadProfile('4');
    await fireEvent.click(screen.getByRole('button', { name: 'Set boot device' }));
    expect(bmcBinding.SetBootDevice).toHaveBeenCalledWith(4, 'BMC_BOOT_DEVICE_PXE', false);
    expect(await screen.findByText('boot device refused')).toBeTruthy();
  });
});
