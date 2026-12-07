import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte';
import App from './App.svelte';
import { connection } from './stores/connection.svelte';

function makeBindings() {
  return {
    DaemonBinding: {
      GetVersion: vi.fn().mockResolvedValue({ version: '1.2.3' }),
      GetStatus: vi.fn().mockResolvedValue({ status: 'SERVING' }),
      GetHealth: vi.fn().mockResolvedValue({ status: 'HEALTHY' }),
      ListServices: vi.fn().mockResolvedValue([]),
    },
    ConnectionBinding: {
      Connect: vi.fn().mockResolvedValue(undefined),
      Disconnect: vi.fn().mockResolvedValue(undefined),
      IsConnected: vi.fn().mockResolvedValue(true),
      GetVersion: vi.fn().mockResolvedValue({}),
    },
    EABBinding: {
      ListCredentials: vi
        .fn()
        .mockResolvedValue({ credentials: [{ id: 7, key_id: 'kid-seven', status: 1 }], total: 1 }),
    },
  };
}

let bindings: ReturnType<typeof makeBindings>;

beforeEach(() => {
  bindings = makeBindings();
  window.go = { main: bindings } as unknown as Window['go'];
  connection.status = 'connected';
});

afterEach(() => {
  cleanup();
  connection.status = 'disconnected';
  delete (window as Partial<Window>).go;
});

function nav(label: string) {
  return screen.getByRole('button', { name: label });
}

describe('App view switch', () => {
  it('opens on the dashboard with its sidebar entry current', async () => {
    render(App);
    expect(await screen.findByRole('heading', { name: 'Dashboard' })).toBeTruthy();
    expect(nav('Dashboard').getAttribute('aria-current')).toBe('page');
    expect(bindings.EABBinding.ListCredentials).not.toHaveBeenCalled();
  });

  it('the EAB Credentials entry mounts the EAB credentials view', async () => {
    render(App);
    await fireEvent.click(nav('EAB Credentials'));
    expect(await screen.findByRole('heading', { name: 'EAB Credentials' })).toBeTruthy();
    expect(await screen.findByText('kid-seven')).toBeTruthy();
    expect(bindings.EABBinding.ListCredentials).toHaveBeenCalled();
    expect(nav('EAB Credentials').getAttribute('aria-current')).toBe('page');
    expect(nav('Dashboard').getAttribute('aria-current')).toBeNull();
    expect(screen.queryByRole('heading', { name: 'Dashboard' })).toBeNull();
  });

  it('an entry without a view yet says so', async () => {
    render(App);
    await fireEvent.click(nav('CA'));
    expect(await screen.findByText('CA has no platformctl view yet.')).toBeTruthy();
  });

  it('shows the connection wizard when not connected', () => {
    connection.status = 'disconnected';
    render(App);
    expect(screen.queryByRole('button', { name: 'EAB Credentials' })).toBeNull();
  });
});
