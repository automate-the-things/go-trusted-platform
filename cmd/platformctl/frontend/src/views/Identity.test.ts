import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte';
import Identity from './Identity.svelte';
import App from '../App.svelte';
import { connection } from '../stores/connection.svelte';
import { nav } from '../stores/nav.svelte';

// The Identity view performs IDevIDService operations of row #2055 through
// the desktop IDevID binding: HasIDevID, HasIAK, GetDeviceAttributes,
// GenerateIAK, DeleteIAK and InstallIDevIDCertificate.

const PEM = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n';

function makeIDevIDBinding() {
  return {
    HasIDevID: vi.fn().mockResolvedValue({ exists: true }),
    // protojson drops a false bool, so a missing IAK reads as {}.
    HasIAK: vi.fn().mockResolvedValue({}),
    GetDeviceAttributes: vi.fn().mockResolvedValue({
      attributes: { tpmManufacturer: 'IBM', platformSerial: 'SN-42' },
    }),
    GenerateIAK: vi.fn().mockResolvedValue({}),
    DeleteIAK: vi.fn().mockRejectedValue(new Error('IAK delete refused')),
    InstallIDevIDCertificate: vi.fn().mockResolvedValue({}),
  };
}

function makeDaemonBinding() {
  return {
    GetVersion: vi.fn().mockResolvedValue({}),
    GetStatus: vi.fn().mockResolvedValue({}),
    GetHealth: vi.fn().mockResolvedValue({}),
    ListServices: vi.fn().mockResolvedValue([]),
    StartService: vi.fn(),
    StopService: vi.fn(),
    RestartService: vi.fn(),
    GetServiceStatus: vi.fn(),
  };
}

let idevid: ReturnType<typeof makeIDevIDBinding>;

beforeEach(() => {
  idevid = makeIDevIDBinding();
  window.go = {
    main: {
      IDevIDBinding: idevid,
      DaemonBinding: makeDaemonBinding(),
      ConnectionBinding: {},
    },
  } as unknown as Window['go'];
});

afterEach(() => {
  cleanup();
  nav.active = 'Dashboard';
  connection.status = 'disconnected';
  delete (window as Partial<Window>).go;
});

async function renderLoaded() {
  render(Identity);
  await screen.findByText('SN-42');
}

describe('Identity', () => {
  it('reads HasIDevID, HasIAK and GetDeviceAttributes on mount', async () => {
    await renderLoaded();
    expect(idevid.HasIDevID).toHaveBeenCalled();
    expect(idevid.HasIAK).toHaveBeenCalled();
    expect(idevid.GetDeviceAttributes).toHaveBeenCalled();
    expect(screen.getByTestId('idevid-exists').textContent).toBe('Present');
    expect(screen.getByTestId('iak-exists').textContent).toBe('Absent');
    expect(screen.getByText('tpmManufacturer')).toBeTruthy();
    expect(screen.getByText('IBM')).toBeTruthy();
  });

  it('Generate IAK calls GenerateIAK and reads HasIAK again', async () => {
    await renderLoaded();
    idevid.HasIAK.mockResolvedValue({ exists: true });
    await fireEvent.click(screen.getByRole('button', { name: 'Generate IAK' }));
    expect(idevid.GenerateIAK).toHaveBeenCalledTimes(1);
    await vi.waitFor(() =>
      expect(screen.getByTestId('iak-exists').textContent).toBe('Present'),
    );
  });

  it('Delete IAK shows the daemon refusal', async () => {
    await renderLoaded();
    await fireEvent.click(screen.getByRole('button', { name: 'Delete IAK' }));
    expect(idevid.DeleteIAK).toHaveBeenCalledTimes(1);
    expect((await screen.findByRole('alert')).textContent).toContain('IAK delete refused');
  });

  it('Install IDevID certificate sends the PEM base64-encoded', async () => {
    await renderLoaded();
    const button = screen.getByRole('button', { name: 'Install IDevID certificate' });
    expect((button as HTMLButtonElement).disabled).toBe(true);
    await fireEvent.input(screen.getByLabelText('IDevID certificate (PEM)'), {
      target: { value: PEM },
    });
    expect((button as HTMLButtonElement).disabled).toBe(false);
    await fireEvent.click(button);
    // A Go []byte parameter is decoded from a base64 JSON string.
    expect(idevid.InstallIDevIDCertificate).toHaveBeenCalledWith(btoa(PEM));
    expect(await screen.findByText('IDevID certificate installed')).toBeTruthy();
  });

  it('shows a read error instead of the identity cards', async () => {
    idevid.HasIDevID.mockRejectedValue(new Error('daemon unreachable'));
    render(Identity);
    expect(await screen.findByText('daemon unreachable')).toBeTruthy();
    expect(screen.queryByTestId('idevid-exists')).toBeNull();
  });

  it('the sidebar Identity item opens the Identity view', async () => {
    connection.status = 'connected';
    render(App);
    await fireEvent.click(screen.getByRole('button', { name: /Identity/ }));
    expect(await screen.findByRole('heading', { name: 'Identity' })).toBeTruthy();
    expect(idevid.HasIDevID).toHaveBeenCalled();
  });
});
