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
});
