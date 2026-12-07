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
