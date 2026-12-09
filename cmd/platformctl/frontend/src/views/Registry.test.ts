import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte';
import Registry from './Registry.svelte';
import { getRegistryBinding } from '../lib/wails';

function makeRegistryBinding() {
  return {
    List: vi.fn().mockResolvedValue({}),
    Inspect: vi.fn().mockResolvedValue({}),
    Delete: vi.fn().mockResolvedValue({}),
    Status: vi.fn().mockResolvedValue({
      health: 'HEALTH_STATUS_HEALTHY',
      version: '2.1.0',
      readOnly: true,
    }),
  };
}

let registryBinding: ReturnType<typeof makeRegistryBinding>;

beforeEach(() => {
  registryBinding = makeRegistryBinding();
  window.go = {
    main: { RegistryBinding: registryBinding },
  } as unknown as Window['go'];
});

afterEach(() => {
  cleanup();
  delete (window as Partial<Window>).go;
});

describe('getRegistryBinding', () => {
  it('returns window.go.main.RegistryBinding', () => {
    expect(getRegistryBinding()).toBe(registryBinding);
  });
});

describe('Registry view: Status', () => {
  it('calls RegistryBinding.Status on mount and shows health, version and mode', async () => {
    render(Registry);
    expect(await screen.findByText('2.1.0')).toBeTruthy();
    expect(registryBinding.Status).toHaveBeenCalledTimes(1);
    expect(screen.getByText('HEALTH_STATUS_HEALTHY')).toBeTruthy();
    expect(screen.getByText('Read-only')).toBeTruthy();
  });

  it('shows Read-write when the registry is not read-only', async () => {
    registryBinding.Status.mockResolvedValue({ health: 'HEALTH_STATUS_HEALTHY', version: '2.1.0' });
    render(Registry);
    expect(await screen.findByText('Read-write')).toBeTruthy();
  });

  it('Refresh queries the status again', async () => {
    render(Registry);
    await screen.findByText('2.1.0');
    await fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    expect(registryBinding.Status).toHaveBeenCalledTimes(2);
  });

  it('shows the binding error', async () => {
    registryBinding.Status.mockRejectedValue(new Error('registry unavailable'));
    render(Registry);
    expect(await screen.findByText('registry unavailable')).toBeTruthy();
    expect(screen.queryByText('2.1.0')).toBeNull();
  });
});

describe('Registry view: List', () => {
  const listed = {
    artifacts: [
      { repository: 'platform/agent', tag: 'v1.0.0', digest: 'sha256:aaa', size: '2048' },
      { repository: 'platform/agent', tag: 'latest', digest: 'sha256:bbb', size: '4096' },
    ],
    total: 2,
  };

  async function listRepository(name: string) {
    render(Registry);
    await screen.findByText('2.1.0');
    await fireEvent.input(screen.getByLabelText('Repository'), { target: { value: name } });
    await fireEvent.click(screen.getByRole('button', { name: 'List' }));
  }

  it('lists the artifacts of a repository through RegistryBinding.List', async () => {
    registryBinding.List.mockResolvedValue(listed);
    await listRepository('platform/agent');
    expect(await screen.findByText('v1.0.0')).toBeTruthy();
    expect(registryBinding.List).toHaveBeenCalledWith('platform/agent', 50, 0);
    expect(screen.getByText('latest')).toBeTruthy();
    expect(screen.getByText('sha256:bbb')).toBeTruthy();
    expect(screen.getByText('2 artifacts')).toBeTruthy();
  });

  it('disables List until a repository is entered', async () => {
    render(Registry);
    await screen.findByText('2.1.0');
    const button = screen.getByRole('button', { name: 'List' }) as HTMLButtonElement;
    expect(button.disabled).toBe(true);
  });

  it('shows an empty state when the repository has no artifacts', async () => {
    registryBinding.List.mockResolvedValue({ artifacts: [], total: 0 });
    await listRepository('empty');
    expect(await screen.findByText('No artifacts in empty')).toBeTruthy();
  });

  it('shows the List error and keeps the status card', async () => {
    registryBinding.List.mockRejectedValue(new Error('repository not found'));
    await listRepository('missing');
    expect(await screen.findByText('repository not found')).toBeTruthy();
    expect(screen.getByText('2.1.0')).toBeTruthy();
  });

  it('shows no Load more when every artifact is loaded', async () => {
    registryBinding.List.mockResolvedValue(listed);
    await listRepository('platform/agent');
    await screen.findByText('v1.0.0');
    expect(screen.queryByRole('button', { name: 'Load more' })).toBeNull();
  });

  it('Load more lists the next page from the loaded count and appends it', async () => {
    registryBinding.List.mockResolvedValueOnce({ ...listed, total: 3 }).mockResolvedValueOnce({
      // The same digest under another tag is a row of its own.
      artifacts: [{ repository: 'platform/agent', tag: 'stable', digest: 'sha256:aaa', size: '2048' }],
      total: 3,
    });
    await listRepository('platform/agent');
    await screen.findByText('v1.0.0');
    expect(screen.getByText('3 artifacts')).toBeTruthy();
    await fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
    expect(registryBinding.List).toHaveBeenLastCalledWith('platform/agent', 50, 2);
    expect(await screen.findByText('stable')).toBeTruthy();
    expect(screen.getByText('v1.0.0')).toBeTruthy();
    expect(screen.getByText('latest')).toBeTruthy();
    expect(screen.getAllByText('sha256:aaa')).toHaveLength(2);
    expect(screen.queryByRole('button', { name: 'Load more' })).toBeNull();
  });

  it('shows the Load more error and keeps the loaded artifacts', async () => {
    registryBinding.List.mockResolvedValueOnce({ ...listed, total: 3 }).mockRejectedValueOnce(
      new Error('registry timed out'),
    );
    await listRepository('platform/agent');
    await screen.findByText('v1.0.0');
    await fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
    expect(await screen.findByText('registry timed out')).toBeTruthy();
    expect(screen.getByText('v1.0.0')).toBeTruthy();
    expect(screen.getByText('sha256:bbb')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Load more' })).toBeTruthy();
  });
});

describe('Registry view: Inspect', () => {
  const listed = {
    artifacts: [{ repository: 'platform/agent', tag: 'v1.0.0', digest: 'sha256:aaa', size: '2048' }],
    total: 1,
  };
  const inspected = {
    detail: {
      artifact: {
        repository: 'platform/agent',
        tag: 'v1.0.0',
        digest: 'sha256:aaa',
        type: 'ARTIFACT_TYPE_CONTAINER_IMAGE',
        state: 'ARTIFACT_STATE_AVAILABLE',
        os: 'linux',
        architecture: 'arm64',
      },
      tags: ['v1.0.0', 'stable'],
      signatures: [{ keyId: 'k1' }],
    },
  };

  async function inspectFirst() {
    registryBinding.List.mockResolvedValue(listed);
    render(Registry);
    await screen.findByText('2.1.0');
    await fireEvent.input(screen.getByLabelText('Repository'), { target: { value: 'platform/agent' } });
    await fireEvent.click(screen.getByRole('button', { name: 'List' }));
    await screen.findByText('v1.0.0');
    await fireEvent.click(screen.getByRole('button', { name: 'Inspect v1.0.0' }));
  }

  it('inspects an artifact through RegistryBinding.Inspect and shows its detail', async () => {
    registryBinding.Inspect.mockResolvedValue(inspected);
    await inspectFirst();
    expect(await screen.findByText('ARTIFACT_TYPE_CONTAINER_IMAGE')).toBeTruthy();
    expect(registryBinding.Inspect).toHaveBeenCalledWith('platform/agent', 'v1.0.0', 'sha256:aaa');
    expect(screen.getByText('ARTIFACT_STATE_AVAILABLE')).toBeTruthy();
    expect(screen.getByText('linux/arm64')).toBeTruthy();
    expect(screen.getByText('v1.0.0, stable')).toBeTruthy();
    expect(screen.getByText('1 signature')).toBeTruthy();
  });

  it('shows the Inspect error and keeps the artifact list', async () => {
    registryBinding.Inspect.mockRejectedValue(new Error('manifest unknown'));
    await inspectFirst();
    expect(await screen.findByText('manifest unknown')).toBeTruthy();
    expect(screen.getByText('sha256:aaa')).toBeTruthy();
  });
});

describe('Registry view: Delete', () => {
  const listed = {
    artifacts: [
      { repository: 'platform/agent', tag: 'v1.0.0', digest: 'sha256:aaa', size: '2048' },
      { repository: 'platform/agent', tag: 'v0.9.0', digest: 'sha256:bbb', size: '1024' },
    ],
    total: 2,
  };

  beforeEach(() => {
    registryBinding.Status.mockResolvedValue({ health: 'HEALTH_STATUS_HEALTHY', version: '2.1.0', readOnly: false });
  });

  async function listFirst() {
    registryBinding.List.mockResolvedValue(listed);
    render(Registry);
    await screen.findByText('2.1.0');
    await fireEvent.input(screen.getByLabelText('Repository'), { target: { value: 'platform/agent' } });
    await fireEvent.click(screen.getByRole('button', { name: 'List' }));
    await screen.findByText('v1.0.0');
  }

  it('asks for confirmation before calling RegistryBinding.Delete', async () => {
    await listFirst();
    await fireEvent.click(screen.getByRole('button', { name: 'Delete v1.0.0' }));
    expect(registryBinding.Delete).not.toHaveBeenCalled();
    expect(screen.getByText('Delete platform/agent@sha256:aaa?')).toBeTruthy();
    await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByText('Delete platform/agent@sha256:aaa?')).toBeNull();
    expect(registryBinding.Delete).not.toHaveBeenCalled();
  });

  it('deletes the artifact on confirm and removes it from the list', async () => {
    registryBinding.Delete.mockResolvedValue({});
    await listFirst();
    await fireEvent.click(screen.getByRole('button', { name: 'Delete v1.0.0' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Confirm delete' }));
    expect(registryBinding.Delete).toHaveBeenCalledWith('platform/agent', 'v1.0.0', 'sha256:aaa');
    expect(await screen.findByText('1 artifacts')).toBeTruthy();
    expect(screen.queryByText('sha256:aaa')).toBeNull();
    expect(screen.getByText('sha256:bbb')).toBeTruthy();
  });

  it('shows the Delete error and keeps the artifact', async () => {
    registryBinding.Delete.mockRejectedValue(new Error('registry is read-only'));
    await listFirst();
    await fireEvent.click(screen.getByRole('button', { name: 'Delete v1.0.0' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Confirm delete' }));
    expect(await screen.findByText('registry is read-only')).toBeTruthy();
    expect(screen.getByText('sha256:aaa')).toBeTruthy();
    expect(screen.getByText('2 artifacts')).toBeTruthy();
  });

  it('disables Delete with the reason when the registry is read-only', async () => {
    registryBinding.Status.mockResolvedValue({ health: 'HEALTH_STATUS_HEALTHY', version: '2.1.0', readOnly: true });
    await listFirst();
    const button = screen.getByRole('button', { name: 'Delete v1.0.0' }) as HTMLButtonElement;
    expect(button.disabled).toBe(true);
    expect(button.title).toBe('The registry is read-only');
    await fireEvent.click(button);
    expect(screen.queryByText('Delete platform/agent@sha256:aaa?')).toBeNull();
    expect(registryBinding.Delete).not.toHaveBeenCalled();
  });
});
