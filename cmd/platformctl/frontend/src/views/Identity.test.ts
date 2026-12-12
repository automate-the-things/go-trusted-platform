import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte';
import Identity from './Identity.svelte';
import App from '../App.svelte';
import { connection } from '../stores/connection.svelte';
import { nav } from '../stores/nav.svelte';

// The Identity view performs IDevIDService operations of row #2055 through
// the desktop IDevID binding: HasIDevID, HasIAK, GetDeviceAttributes,
// GenerateIAK, InstallIDevIDCertificate, CreateIAKCSR,
// InstallIAKCertificate, DeleteIAKCertificate, CreateLDevID,
// FlushTransientContexts and ActivateCredential.

const PEM = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n';
const CSR = '-----BEGIN CERTIFICATE REQUEST-----\nMIIC\n-----END CERTIFICATE REQUEST-----\n';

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
    // A Go []byte answers as a base64 JSON string.
    CreateIAKCSR: vi.fn().mockResolvedValue({ csrPem: btoa(CSR) }),
    InstallIAKCertificate: vi.fn().mockResolvedValue({}),
    DeleteIAKCertificate: vi.fn().mockRejectedValue(new Error('no IAK certificate')),
    CreateLDevID: vi.fn().mockResolvedValue({}),
    FlushTransientContexts: vi.fn().mockResolvedValue({ flushedCount: 3 }),
    ActivateCredential: vi.fn().mockResolvedValue({ decryptedSecret: 'c2VjcmV0' }),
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

// A destructive write asks first: the click opens the confirmation and calls
// nothing; Confirm calls the binding once.
async function clickAndConfirm(name: string, call: ReturnType<typeof vi.fn>) {
  await fireEvent.click(screen.getByRole('button', { name }));
  expect(call).not.toHaveBeenCalled();
  expect(screen.getByRole('alertdialog')).toBeTruthy();
  await fireEvent.click(screen.getByRole('button', { name: 'Confirm' }));
  expect(call).toHaveBeenCalledTimes(1);
  expect(screen.queryByRole('alertdialog')).toBeNull();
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
    await clickAndConfirm('Generate IAK', idevid.GenerateIAK);
    await vi.waitFor(() =>
      expect(screen.getByTestId('iak-exists').textContent).toBe('Present'),
    );
  });

  it('disables Generate IAK with its reason while the TPM holds an IAK: the daemon refuses another', async () => {
    idevid.HasIAK.mockResolvedValue({ exists: true });
    await renderLoaded();
    expect(screen.getByTestId('iak-exists').textContent).toBe('Present');
    const generate = screen.getByRole('button', { name: 'Generate IAK' }) as HTMLButtonElement;
    expect(generate.disabled).toBe(true);
    expect(screen.getByTestId('generate-iak-reason').textContent).toContain('already holds an IAK');
    await fireEvent.click(generate);
    expect(idevid.GenerateIAK).not.toHaveBeenCalled();
  });

  it('offers no Delete IAK control: the daemon refuses DeleteIAK on every transport', async () => {
    await renderLoaded();
    expect(screen.queryByRole('button', { name: 'Delete IAK' })).toBeNull();
    expect(screen.getByRole('button', { name: 'Delete IAK certificate' })).toBeTruthy();
    expect(idevid.DeleteIAK).not.toHaveBeenCalled();
  });

  it('Install IDevID certificate sends the PEM base64-encoded', async () => {
    await renderLoaded();
    const button = screen.getByRole('button', { name: 'Install IDevID certificate' });
    expect((button as HTMLButtonElement).disabled).toBe(true);
    await fireEvent.input(screen.getByLabelText('IDevID certificate (PEM)'), {
      target: { value: PEM },
    });
    expect((button as HTMLButtonElement).disabled).toBe(false);
    await clickAndConfirm('Install IDevID certificate', idevid.InstallIDevIDCertificate);
    // A Go []byte parameter is decoded from a base64 JSON string.
    expect(idevid.InstallIDevIDCertificate).toHaveBeenCalledWith(btoa(PEM));
    expect(await screen.findByText('IDevID certificate installed')).toBeTruthy();
  });

  it('Create IAK CSR sends the common name and shows the decoded CSR', async () => {
    await renderLoaded();
    await fireEvent.input(screen.getByLabelText('IAK CSR common name'), {
      target: { value: 'iak.example' },
    });
    await fireEvent.click(screen.getByRole('button', { name: 'Create IAK CSR' }));
    expect(idevid.CreateIAKCSR).toHaveBeenCalledWith('iak.example');
    await vi.waitFor(() => expect(screen.getByTestId('iak-csr').textContent).toBe(CSR));
  });

  it('Install IAK certificate sends the PEM base64-encoded', async () => {
    await renderLoaded();
    const button = screen.getByRole('button', { name: 'Install IAK certificate' });
    expect((button as HTMLButtonElement).disabled).toBe(true);
    await fireEvent.input(screen.getByLabelText('IAK certificate (PEM)'), {
      target: { value: PEM },
    });
    await clickAndConfirm('Install IAK certificate', idevid.InstallIAKCertificate);
    expect(idevid.InstallIAKCertificate).toHaveBeenCalledWith(btoa(PEM));
    expect(await screen.findByText('IAK certificate installed')).toBeTruthy();
  });

  it('Delete IAK certificate shows the daemon refusal', async () => {
    await renderLoaded();
    await clickAndConfirm('Delete IAK certificate', idevid.DeleteIAKCertificate);
    expect((await screen.findByRole('alert')).textContent).toContain('no IAK certificate');
  });

  it('Cancel closes the confirmation without calling the binding', async () => {
    await renderLoaded();
    await fireEvent.click(screen.getByRole('button', { name: 'Delete IAK certificate' }));
    expect(screen.getByRole('alertdialog')).toBeTruthy();
    await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(idevid.DeleteIAKCertificate).not.toHaveBeenCalled();
  });

  it('Create LDevID sends the common name', async () => {
    await renderLoaded();
    const button = screen.getByRole('button', { name: 'Create LDevID' });
    expect((button as HTMLButtonElement).disabled).toBe(true);
    await fireEvent.input(screen.getByLabelText('LDevID common name'), {
      target: { value: 'ldevid.example' },
    });
    await fireEvent.click(button);
    expect(idevid.CreateLDevID).toHaveBeenCalledWith('ldevid.example');
    expect(await screen.findByText('LDevID created')).toBeTruthy();
  });

  it('Flush transient contexts reports the flushed count', async () => {
    await renderLoaded();
    await clickAndConfirm('Flush transient contexts', idevid.FlushTransientContexts);
    expect(await screen.findByText('Flushed 3 transient contexts')).toBeTruthy();
  });

  it('Activate credential sends the base64 blob and secret and shows the answer', async () => {
    await renderLoaded();
    const button = screen.getByRole('button', { name: 'Activate credential' });
    expect((button as HTMLButtonElement).disabled).toBe(true);
    await fireEvent.input(screen.getByLabelText('Credential blob (base64)'), {
      target: { value: 'YmxvYg==' },
    });
    await fireEvent.input(screen.getByLabelText('Encrypted secret (base64)'), {
      target: { value: 'c2Vj' },
    });
    await fireEvent.click(button);
    expect(idevid.ActivateCredential).toHaveBeenCalledWith('YmxvYg==', 'c2Vj');
    await vi.waitFor(() =>
      expect(screen.getByTestId('activated-secret').textContent).toBe('c2VjcmV0'),
    );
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
