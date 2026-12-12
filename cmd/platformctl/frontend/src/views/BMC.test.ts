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
    // protojson skips zero values: nothing mounted reads as {}.
    VirtualMediaStatus: vi.fn().mockResolvedValue({}),
    MountISO: vi.fn().mockResolvedValue({ mounted: true }),
    UnmountISO: vi.fn().mockResolvedValue({}),
    GetSensors: vi.fn().mockResolvedValue({
      sensors: [
        { name: 'CPU Temp', value: 41.5, units: 'C', status: 'ok' },
        { name: 'Fan 1', value: 3200, units: 'RPM', status: 'warning' },
      ],
    }),
    GetSystemInfo: vi.fn().mockResolvedValue({
      manufacturer: 'Dell Inc.',
      product: 'PowerEdge R650',
      serialNumber: 'SN-1234',
      firmwareVersion: '7.00.00',
      biosVersion: '1.9.2',
    }),
    Provision: vi.fn().mockResolvedValue({
      provisionId: 'prov-1',
      status: 'BMC_PROVISIONING_STATUS_PENDING',
    }),
    ProvisionStatus: vi.fn().mockResolvedValue({}),
    GetWebCertificate: vi.fn().mockResolvedValue({
      subject: 'CN=bmc-7',
      issuer: 'CN=Platform CA',
      serialNumber: '0a1b',
      notAfter: '2027-03-01T00:00:00Z',
      daysRemaining: 84,
      subjectAlternativeNames: ['bmc-7.lan', '10.0.0.7'],
      fingerprint: 'AB:CD:EF',
    }),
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

// clickAndConfirm presses a destructive action, checks it waits for the
// operator, then confirms it.
async function clickAndConfirm(name: string, call: ReturnType<typeof vi.fn>) {
  const before = call.mock.calls.length;
  await fireEvent.click(screen.getByRole('button', { name }));
  expect(screen.getByRole('alertdialog', { name: 'Confirm' })).toBeTruthy();
  expect(call.mock.calls.length).toBe(before);
  await fireEvent.click(screen.getByRole('button', { name: 'Confirm' }));
  expect(screen.queryByRole('alertdialog')).toBeNull();
  await vi.waitFor(() => expect(call.mock.calls.length).toBe(before + 1));
  await vi.waitFor(() =>
    expect((screen.getByRole('button', { name }) as HTMLButtonElement).disabled).toBe(false),
  );
}

describe('BMC destructive actions ask first', () => {
  const cases: Array<{
    name: string;
    call: () => ReturnType<typeof vi.fn>;
    prompt: RegExp;
  }> = [
    { name: 'Power Off', call: () => bmcBinding.PowerOff, prompt: /Power Off the server of profile 7\?/ },
    { name: 'Reset', call: () => bmcBinding.PowerReset, prompt: /Reset the server of profile 7\?/ },
    { name: 'Cycle', call: () => bmcBinding.PowerCycle, prompt: /Cycle the server of profile 7\?/ },
    {
      name: 'Provision',
      call: () => bmcBinding.Provision,
      prompt: /Provision profile 7 from the server default\? This reimages the host\./,
    },
    {
      name: 'Unmount',
      call: () => bmcBinding.UnmountISO,
      prompt: /Unmount the virtual media of profile 7\?/,
    },
  ];

  for (const c of cases) {
    it(`${c.name} opens a confirmation naming the profile and calls nothing`, async () => {
      await loadProfile('7');
      await fireEvent.click(screen.getByRole('button', { name: c.name }));
      const dialog = screen.getByRole('alertdialog', { name: 'Confirm' });
      expect(dialog.textContent).toMatch(c.prompt);
      expect(c.call()).not.toHaveBeenCalled();
    });

    it(`${c.name} Cancel closes the confirmation without calling the binding`, async () => {
      await loadProfile('7');
      await fireEvent.click(screen.getByRole('button', { name: c.name }));
      await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
      expect(screen.queryByRole('alertdialog')).toBeNull();
      expect(c.call()).not.toHaveBeenCalled();
    });
  }

  it('Provision names the installer URL it will use', async () => {
    await loadProfile('7');
    await fireEvent.input(screen.getByLabelText('Installer ISO URL'), {
      target: { value: 'http://boot/install.iso' },
    });
    await fireEvent.click(screen.getByRole('button', { name: 'Provision' }));
    expect(screen.getByRole('alertdialog', { name: 'Confirm' }).textContent).toMatch(
      /Provision profile 7 from http:\/\/boot\/install\.iso\?/,
    );
  });
});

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

  it('Power Off, Reset and Cycle call their binding after Confirm', async () => {
    await loadProfile('3');
    await clickAndConfirm('Power Off', bmcBinding.PowerOff);
    await clickAndConfirm('Reset', bmcBinding.PowerReset);
    await clickAndConfirm('Cycle', bmcBinding.PowerCycle);
    expect(bmcBinding.PowerOff).toHaveBeenCalledWith(3);
    expect(bmcBinding.PowerReset).toHaveBeenCalledWith(3);
    expect(bmcBinding.PowerCycle).toHaveBeenCalledWith(3);
  });

  it('Power On runs without asking', async () => {
    await loadProfile('7');
    await fireEvent.click(screen.getByRole('button', { name: 'Power On' }));
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(bmcBinding.PowerOn).toHaveBeenCalledWith(7);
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

describe('BMC virtual media', () => {
  it('reads the virtual media status of the loaded profile', async () => {
    await loadProfile('7');
    expect(bmcBinding.VirtualMediaStatus).toHaveBeenCalledWith(7);
    await vi.waitFor(() =>
      expect(screen.getByTestId('bmc-virtual-media').textContent).toBe('Not mounted'),
    );
  });

  it('disables Mount and Unmount until a profile is loaded', () => {
    render(BMC);
    for (const name of ['Mount', 'Unmount']) {
      expect((screen.getByRole('button', { name }) as HTMLButtonElement).disabled).toBe(true);
    }
  });

  it('mounts the ISO URL and shows the mounted image', async () => {
    await loadProfile('7');
    bmcBinding.VirtualMediaStatus.mockResolvedValue({
      mounted: true,
      imageUrl: 'http://boot/live.iso',
      mediaType: 'CD',
    });
    await fireEvent.input(screen.getByLabelText('ISO URL'), {
      target: { value: ' http://boot/live.iso ' },
    });
    await fireEvent.click(screen.getByRole('button', { name: 'Mount' }));
    expect(bmcBinding.MountISO).toHaveBeenCalledWith(7, 'http://boot/live.iso');
    await vi.waitFor(() =>
      expect(screen.getByTestId('bmc-virtual-media').textContent).toBe('http://boot/live.iso (CD)'),
    );
  });

  it('refuses an empty ISO URL', async () => {
    await loadProfile('7');
    await fireEvent.click(screen.getByRole('button', { name: 'Mount' }));
    expect(await screen.findByText('An ISO URL is required')).toBeTruthy();
    expect(bmcBinding.MountISO).not.toHaveBeenCalled();
  });

  it('unmounts the virtual media', async () => {
    bmcBinding.VirtualMediaStatus.mockResolvedValue({ mounted: true, imageUrl: 'http://boot/a.iso' });
    await loadProfile('5');
    await vi.waitFor(() =>
      expect(screen.getByTestId('bmc-virtual-media').textContent).toBe('http://boot/a.iso'),
    );
    bmcBinding.VirtualMediaStatus.mockResolvedValue({});
    await clickAndConfirm('Unmount', bmcBinding.UnmountISO);
    expect(bmcBinding.UnmountISO).toHaveBeenCalledWith(5);
    await vi.waitFor(() =>
      expect(screen.getByTestId('bmc-virtual-media').textContent).toBe('Not mounted'),
    );
  });

  it('shows the error when mounting fails', async () => {
    bmcBinding.MountISO.mockRejectedValue(new Error('virtual media unsupported'));
    await loadProfile('7');
    await fireEvent.input(screen.getByLabelText('ISO URL'), { target: { value: 'http://x/y.iso' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Mount' }));
    expect(await screen.findByText('virtual media unsupported')).toBeTruthy();
  });
});

describe('BMC sensors', () => {
  it('lists the sensor readings of the loaded profile', async () => {
    await loadProfile('7');
    expect(bmcBinding.GetSensors).toHaveBeenCalledWith(7);
    expect(await screen.findByText('CPU Temp')).toBeTruthy();
    expect(screen.getByText('41.5 C')).toBeTruthy();
    expect(screen.getByText('Fan 1')).toBeTruthy();
    expect(screen.getByText('3200 RPM')).toBeTruthy();
    expect(screen.getByText('warning')).toBeTruthy();
  });

  it('says so when the BMC reports no sensors', async () => {
    bmcBinding.GetSensors.mockResolvedValue({});
    await loadProfile('7');
    expect(await screen.findByText('No sensor readings')).toBeTruthy();
  });

  it('refreshes the sensors on demand', async () => {
    await loadProfile('7');
    await screen.findByText('CPU Temp');
    bmcBinding.GetSensors.mockResolvedValue({
      sensors: [{ name: 'Inlet Temp', value: 22, units: 'C', status: 'ok' }],
    });
    await fireEvent.click(screen.getByRole('button', { name: 'Refresh sensors' }));
    expect(await screen.findByText('Inlet Temp')).toBeTruthy();
    expect(bmcBinding.GetSensors).toHaveBeenCalledTimes(2);
  });

  it('shows the error when the sensors cannot be read', async () => {
    bmcBinding.GetSensors.mockRejectedValue(new Error('sensors unavailable'));
    await loadProfile('7');
    expect(await screen.findByText('sensors unavailable')).toBeTruthy();
  });
});

describe('BMC system info', () => {
  it('shows the system info of the loaded profile', async () => {
    await loadProfile('7');
    expect(await screen.findByText('Dell Inc.')).toBeTruthy();
    expect(bmcBinding.GetSystemInfo).toHaveBeenCalledWith(7);
    expect(screen.getByText('PowerEdge R650')).toBeTruthy();
    expect(screen.getByText('SN-1234')).toBeTruthy();
    expect(screen.getByText('7.00.00')).toBeTruthy();
    expect(screen.getByText('1.9.2')).toBeTruthy();
  });

  it('shows a dash for a field the BMC does not report', async () => {
    bmcBinding.GetSystemInfo.mockResolvedValue({ manufacturer: 'Supermicro' });
    await loadProfile('7');
    await screen.findByText('Supermicro');
    await vi.waitFor(() =>
      expect(screen.getByTestId('bmc-system-serial').textContent).toBe('-'),
    );
  });

  it('shows the error when the system info cannot be read', async () => {
    bmcBinding.GetSystemInfo.mockRejectedValue(new Error('system info unavailable'));
    await loadProfile('7');
    expect(await screen.findByText('system info unavailable')).toBeTruthy();
  });
});


describe('BMC provisioning', () => {
  it('reads the provisioning status of the loaded profile', async () => {
    bmcBinding.ProvisionStatus.mockResolvedValue({
      status: 'BMC_PROVISIONING_STATUS_INSTALLING',
      message: 'installing packages',
    });
    await loadProfile('7');
    await vi.waitFor(() => expect(bmcBinding.ProvisionStatus).toHaveBeenCalledWith(7));
    await vi.waitFor(() =>
      expect(screen.getByTestId('bmc-provision-status').textContent).toBe('INSTALLING'),
    );
    expect(screen.getByText('installing packages')).toBeTruthy();
  });

  it('shows UNSPECIFIED when no install was started', async () => {
    await loadProfile('7');
    await vi.waitFor(() =>
      expect(screen.getByTestId('bmc-provision-status').textContent).toBe('UNSPECIFIED'),
    );
  });

  it('disables Provision until a profile is loaded', () => {
    render(BMC);
    expect((screen.getByRole('button', { name: 'Provision' }) as HTMLButtonElement).disabled).toBe(
      true,
    );
  });

  it('provisions with the installer URL and re-reads the status', async () => {
    await loadProfile('7');
    bmcBinding.ProvisionStatus.mockResolvedValue({ status: 'BMC_PROVISIONING_STATUS_PENDING' });
    await fireEvent.input(screen.getByLabelText('Installer ISO URL'), {
      target: { value: ' http://boot/install.iso ' },
    });
    await clickAndConfirm('Provision', bmcBinding.Provision);
    expect(bmcBinding.Provision).toHaveBeenCalledWith(7, 'http://boot/install.iso');
    await vi.waitFor(() =>
      expect(screen.getByTestId('bmc-provision-status').textContent).toBe('PENDING'),
    );
    expect(screen.getByTestId('bmc-provision-id').textContent).toBe('prov-1');
  });

  it('provisions with an empty URL to use the server default', async () => {
    await loadProfile('7');
    await clickAndConfirm('Provision', bmcBinding.Provision);
    expect(bmcBinding.Provision).toHaveBeenCalledWith(7, '');
  });

  it('shows the error when provisioning fails', async () => {
    bmcBinding.Provision.mockRejectedValue(new Error('baremetal service not configured'));
    await loadProfile('7');
    await clickAndConfirm('Provision', bmcBinding.Provision);
    expect(await screen.findByText('baremetal service not configured')).toBeTruthy();
  });
});

describe('BMC web certificate', () => {
  it('shows the web certificate of the loaded profile', async () => {
    await loadProfile('7');
    expect(await screen.findByText('CN=bmc-7')).toBeTruthy();
    expect(bmcBinding.GetWebCertificate).toHaveBeenCalledWith(7);
    expect(screen.getByText('CN=Platform CA')).toBeTruthy();
    expect(screen.getByText('0a1b')).toBeTruthy();
    expect(screen.getByText('2027-03-01T00:00:00Z')).toBeTruthy();
    expect(screen.getByTestId('bmc-cert-days').textContent).toBe('84');
    expect(screen.getByText('bmc-7.lan, 10.0.0.7')).toBeTruthy();
    expect(screen.getByText('AB:CD:EF')).toBeTruthy();
  });

  it('shows a dash for a field the certificate does not carry', async () => {
    bmcBinding.GetWebCertificate.mockResolvedValue({ subject: 'CN=only' });
    await loadProfile('7');
    await screen.findByText('CN=only');
    expect(screen.getByTestId('bmc-cert-days').textContent).toBe('-');
    expect(screen.getByTestId('bmc-cert-sans').textContent).toBe('-');
  });

  it('shows the error when the certificate cannot be read', async () => {
    bmcBinding.GetWebCertificate.mockRejectedValue(new Error('certificate unavailable'));
    await loadProfile('7');
    expect(await screen.findByText('certificate unavailable')).toBeTruthy();
  });
});
