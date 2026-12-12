import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte';
import App from './App.svelte';
import { connection } from './stores/connection.svelte';
import { nav } from './stores/nav.svelte';

// The binding names the desktop window binds (newGUIBindings in
// cmd/platformctl/gui_bindings.go); TestGUIBindingNamesMatchFrontendE2E
// keeps this line and the Go side in step.
const GO_BOUND_BINDINGS = ['ConnectionBinding', 'DaemonBinding', 'CABinding', 'BMCBinding', 'IDevIDBinding', 'InvitationBinding', 'EABBinding', 'RegistryBinding', 'TenantBinding', 'IAMBinding'];

function makeBindings(readOnly: boolean) {
  return {
    ConnectionBinding: {
      Connect: vi.fn().mockResolvedValue(undefined),
      Disconnect: vi.fn().mockResolvedValue(undefined),
      IsConnected: vi.fn().mockResolvedValue(false),
      GetVersion: vi.fn().mockResolvedValue({}),
    },
    DaemonBinding: {
      GetVersion: vi.fn().mockResolvedValue({ version: '1.2.3' }),
      GetStatus: vi.fn().mockResolvedValue({ status: 'SERVING' }),
      GetHealth: vi.fn().mockResolvedValue({ status: 'HEALTHY' }),
      ListServices: vi.fn().mockResolvedValue([{ name: 'registry', status: 'RUNNING' }]),
      StartService: vi.fn().mockResolvedValue(undefined),
      StopService: vi.fn().mockResolvedValue(undefined),
      RestartService: vi.fn().mockResolvedValue(undefined),
      GetServiceStatus: vi.fn().mockResolvedValue({}),
    },
    CABinding: {},
    BMCBinding: {},
    IDevIDBinding: {},
    InvitationBinding: {},
    EABBinding: {
      Capabilities: vi
        .fn()
        .mockResolvedValue([{ op: 'GET /api/v1/eab/credentials', enabled: true }]),
      ListCredentials: vi
        .fn()
        .mockResolvedValue({ credentials: [{ id: 7, key_id: 'kid-seven', status: 1 }], total: 1 }),
    },
    RegistryBinding: {
      List: vi.fn().mockResolvedValue({
        artifacts: [{ tag: 'v1.0.0', digest: 'sha256:aaa' }],
        total: 1,
      }),
      Inspect: vi.fn().mockResolvedValue({}),
      Delete: vi.fn().mockResolvedValue({}),
      Status: vi.fn().mockResolvedValue({ health: 'HEALTH_STATUS_HEALTHY', version: '2.1.0', readOnly }),
    },
    TenantBinding: {},
    IAMBinding: {},
  };
}

let bindings: ReturnType<typeof makeBindings>;

function bind(readOnly: boolean) {
  bindings = makeBindings(readOnly);
  window.go = { main: bindings } as unknown as Window['go'];
}

beforeEach(() => bind(true));

afterEach(() => {
  cleanup();
  connection.status = 'disconnected';
  nav.active = 'Dashboard';
  delete (window as Partial<Window>).go;
});

async function openRegistry() {
  render(App);
  await connection.connect('grpc', 'localhost:10443');
  await screen.findByText('Services (1)');
  await fireEvent.click(screen.getByRole('button', { name: /Registry/ }));
  expect(await screen.findByText('2.1.0')).toBeTruthy();
}

describe('desktop app end to end: Registry view over the bound RegistryBinding', () => {
  it('binds exactly the names the Go side binds', () => {
    expect(Object.keys(window.go.main).sort()).toEqual([...GO_BOUND_BINDINGS].sort());
  });

  it('connects, opens Registry, shows the status card, lists and disables Delete when read-only', async () => {
    await openRegistry();
    expect(bindings.ConnectionBinding.Connect).toHaveBeenCalledWith('grpc', 'localhost:10443', {});
    expect(bindings.RegistryBinding.Status).toHaveBeenCalledTimes(1);
    expect(screen.getByText('HEALTH_STATUS_HEALTHY')).toBeTruthy();
    expect(screen.getByText('Read-only')).toBeTruthy();

    await fireEvent.input(screen.getByLabelText('Repository'), { target: { value: 'platform/agent' } });
    await fireEvent.click(screen.getByRole('button', { name: 'List' }));
    expect(await screen.findByText('v1.0.0')).toBeTruthy();
    expect(bindings.RegistryBinding.List).toHaveBeenCalledWith('platform/agent', 50, 0);
    expect(screen.getByText('sha256:aaa')).toBeTruthy();

    const del = screen.getByRole('button', { name: 'Delete v1.0.0' }) as HTMLButtonElement;
    expect(del.disabled).toBe(true);
    expect(del.title).toBe('The registry is read-only');
    await fireEvent.click(del);
    expect(screen.queryByRole('button', { name: 'Confirm delete' })).toBeNull();
    expect(bindings.RegistryBinding.Delete).not.toHaveBeenCalled();
  });

  it('enables Delete and calls RegistryBinding.Delete when the registry is read-write', async () => {
    bind(false);
    await openRegistry();
    expect(screen.getByText('Read-write')).toBeTruthy();
    await fireEvent.input(screen.getByLabelText('Repository'), { target: { value: 'platform/agent' } });
    await fireEvent.click(screen.getByRole('button', { name: 'List' }));
    await screen.findByText('v1.0.0');
    const del = screen.getByRole('button', { name: 'Delete v1.0.0' }) as HTMLButtonElement;
    expect(del.disabled).toBe(false);
    await fireEvent.click(del);
    await fireEvent.click(screen.getByRole('button', { name: 'Confirm delete' }));
    expect(bindings.RegistryBinding.Delete).toHaveBeenCalledWith('platform/agent', 'v1.0.0', 'sha256:aaa');
  });
});

describe('desktop app: EAB Credentials view over the bound EABBinding', () => {
  it('opens on the dashboard without listing credentials', async () => {
    connection.status = 'connected';
    render(App);
    expect(await screen.findByRole('heading', { name: 'Dashboard' })).toBeTruthy();
    expect(bindings.EABBinding.ListCredentials).not.toHaveBeenCalled();
  });

  it('the EAB Credentials entry mounts the EAB credentials view', async () => {
    connection.status = 'connected';
    render(App);
    await fireEvent.click(screen.getByRole('button', { name: /EAB Credentials/ }));
    expect(await screen.findByRole('heading', { name: 'EAB Credentials' })).toBeTruthy();
    expect(await screen.findByText('kid-seven')).toBeTruthy();
    expect(bindings.EABBinding.ListCredentials).toHaveBeenCalled();
    expect(screen.queryByRole('heading', { name: 'Dashboard' })).toBeNull();
  });

  it('shows the connection wizard when not connected', () => {
    render(App);
    expect(screen.queryByRole('button', { name: /EAB Credentials/ })).toBeNull();
  });
});
