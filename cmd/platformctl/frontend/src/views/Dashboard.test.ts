import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte';
import Dashboard from './Dashboard.svelte';
import { nav } from '../stores/nav.svelte';

function makeDaemonBinding() {
  return {
    GetVersion: vi.fn().mockResolvedValue({ version: '1.2.3' }),
    GetStatus: vi.fn().mockResolvedValue({ status: 'SERVING' }),
    GetHealth: vi.fn().mockResolvedValue({ status: 'HEALTHY' }),
    ListServices: vi.fn().mockResolvedValue([
      { name: 'kms', status: 'RUNNING' },
      { name: 'ca', status: 'STOPPED' },
    ]),
    StartService: vi.fn().mockResolvedValue(undefined),
    StopService: vi.fn().mockResolvedValue(undefined),
    RestartService: vi.fn().mockResolvedValue(undefined),
    GetServiceStatus: vi.fn().mockResolvedValue({}),
  };
}

function makeConnectionBinding() {
  return {
    Connect: vi.fn().mockResolvedValue(undefined),
    Disconnect: vi.fn().mockResolvedValue(undefined),
    IsConnected: vi.fn().mockResolvedValue(true),
    GetVersion: vi.fn().mockResolvedValue({}),
  };
}

let daemonBinding: ReturnType<typeof makeDaemonBinding>;

beforeEach(() => {
  daemonBinding = makeDaemonBinding();
  window.go = {
    main: {
      DaemonBinding: daemonBinding,
      ConnectionBinding: makeConnectionBinding(),
      TenantBinding: {
        ListTenants: vi.fn().mockResolvedValue({ tenants: [] }),
        CreateTenant: vi.fn().mockResolvedValue({}),
        DeleteTenant: vi.fn().mockResolvedValue({}),
      },
    },
  } as unknown as Window['go'];
});

afterEach(() => {
  cleanup();
  nav.active = 'Dashboard';
  delete (window as Partial<Window>).go;
});

async function renderLoaded() {
  render(Dashboard);
  await screen.findByText('kms');
}

describe('Dashboard', () => {
  it('loads version, status, health and services on mount', async () => {
    await renderLoaded();
    expect(daemonBinding.GetVersion).toHaveBeenCalled();
    expect(daemonBinding.GetStatus).toHaveBeenCalled();
    expect(daemonBinding.GetHealth).toHaveBeenCalledWith(true);
    expect(daemonBinding.ListServices).toHaveBeenCalled();
    expect(screen.getByText('1.2.3')).toBeTruthy();
    expect(screen.getByText('SERVING')).toBeTruthy();
    expect(screen.getByText('HEALTHY')).toBeTruthy();
    expect(screen.getByText('Services (2)')).toBeTruthy();
    expect(screen.queryByText('Tenants (0)')).toBeNull();
    await fireEvent.click(screen.getByRole('button', { name: /IAM/ }));
    expect(await screen.findByText('Tenants (0)')).toBeTruthy();
    expect(screen.queryByText('Services (2)')).toBeNull();
  });

  it('the BMC nav item opens the BMC view, and Dashboard returns to the cards', async () => {
    await renderLoaded();
    await fireEvent.click(screen.getByRole('button', { name: /BMC/ }));
    expect(screen.getByRole('heading', { name: 'BMC' })).toBeTruthy();
    expect(screen.queryByRole('heading', { name: 'Dashboard' })).toBeNull();
    expect(screen.queryByText('Services (2)')).toBeNull();

    await fireEvent.click(screen.getByRole('button', { name: /Dashboard/ }));
    expect(screen.getByRole('heading', { name: 'Dashboard' })).toBeTruthy();
    expect(await screen.findByText('Services (2)')).toBeTruthy();
    expect(screen.queryByRole('heading', { name: 'BMC' })).toBeNull();
  });

  it('Start calls StartService with the stopped service name', async () => {
    await renderLoaded();
    await fireEvent.click(screen.getByRole('button', { name: 'Start' }));
    expect(daemonBinding.StartService).toHaveBeenCalledWith('ca');
    expect(daemonBinding.StopService).not.toHaveBeenCalled();
  });

  it('Stop calls StopService with the running service name', async () => {
    await renderLoaded();
    await fireEvent.click(screen.getByRole('button', { name: 'Stop' }));
    expect(daemonBinding.StopService).toHaveBeenCalledWith('kms');
    expect(daemonBinding.StartService).not.toHaveBeenCalled();
  });

  it('Restart calls RestartService with the running service name', async () => {
    await renderLoaded();
    await fireEvent.click(screen.getByRole('button', { name: 'Restart' }));
    expect(daemonBinding.RestartService).toHaveBeenCalledWith('kms');
  });

  it('Refresh queries the daemon again', async () => {
    await renderLoaded();
    daemonBinding.ListServices.mockClear();
    await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(daemonBinding.ListServices).toHaveBeenCalledTimes(1);
  });

  it('the Registry nav item shows the Registry view and calls RegistryBinding.Status', async () => {
    const registryStatus = vi.fn().mockResolvedValue({
      health: 'HEALTH_STATUS_HEALTHY',
      version: '9.9.9',
      readOnly: false,
    });
    (window.go as unknown as { main: Record<string, unknown> }).main.RegistryBinding = {
      List: vi.fn().mockResolvedValue({}),
      Inspect: vi.fn().mockResolvedValue({}),
      Delete: vi.fn().mockResolvedValue({}),
      Status: registryStatus,
    };
    await renderLoaded();
    await fireEvent.click(screen.getByRole('button', { name: /Registry/ }));
    expect(screen.getByRole('heading', { name: 'Registry' })).toBeTruthy();
    expect(await screen.findByText('9.9.9')).toBeTruthy();
    expect(registryStatus).toHaveBeenCalled();
    expect(screen.queryByText('Services (2)')).toBeNull();

    await fireEvent.click(screen.getByRole('button', { name: /Dashboard/ }));
    expect(await screen.findByText('Services (2)')).toBeTruthy();
    expect(screen.queryByRole('heading', { name: 'Registry' })).toBeNull();
  });

  it('shows the binding error instead of the cards', async () => {
    daemonBinding.GetStatus.mockRejectedValue(new Error('daemon unreachable'));
    render(Dashboard);
    expect(await screen.findByText('daemon unreachable')).toBeTruthy();
    expect(screen.queryByText('kms')).toBeNull();
  });

  // InvitationService (row #2056): the Invitation Details view is reachable
  // from the connected app, not only from its own unit test.
  it('shows the Invitation Details view with its lookups', async () => {
    await renderLoaded();
    expect(screen.getByRole('heading', { name: 'Invitation Details' })).toBeTruthy();
    expect(screen.getByLabelText('Invitation ID')).toBeTruthy();
    expect(screen.getByLabelText('Invitation token')).toBeTruthy();
  });
});

describe('Dashboard sidebar items with no view yet', () => {
  it.each(['CA', 'Devices', 'TPM', 'KMS', 'SDN', 'Compute'])(
    'the %s nav item shows the not-available view, not the Dashboard',
    async (item) => {
      await renderLoaded();
      await fireEvent.click(screen.getByRole('button', { name: new RegExp(`^\\S*\\s*${item}$`) }));
      expect(screen.getByRole('heading', { name: item })).toBeTruthy();
      expect(screen.getByText(`${item} is not available in this version.`)).toBeTruthy();
      expect(screen.queryByRole('heading', { name: 'Dashboard' })).toBeNull();
      expect(screen.queryByText('Services (2)')).toBeNull();
      expect(daemonBinding.ListServices).toHaveBeenCalledTimes(1);
    },
  );

  it('the Registry nav item shows the Registry view, not the not-available view', async () => {
    (window.go as unknown as { main: Record<string, unknown> }).main.RegistryBinding = {
      List: vi.fn().mockResolvedValue({}),
      Inspect: vi.fn().mockResolvedValue({}),
      Delete: vi.fn().mockResolvedValue({}),
      Status: vi.fn().mockResolvedValue({ health: 'HEALTH_STATUS_HEALTHY', version: '9.9.9', readOnly: false }),
    };
    await renderLoaded();
    await fireEvent.click(screen.getByRole('button', { name: /Registry/ }));
    expect(screen.getByRole('heading', { name: 'Registry' })).toBeTruthy();
    expect(screen.queryByText(/is not available in this version/)).toBeNull();
    expect(screen.queryByRole('heading', { name: 'Dashboard' })).toBeNull();
  });
});
