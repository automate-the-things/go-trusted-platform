import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte';
import Tenants from './Tenants.svelte';

function makeTenantBinding() {
  return {
    ListTenants: vi.fn().mockResolvedValue({
      tenants: [
        { id: 't-1', name: 'acme', displayName: 'Acme Corp', state: 'TENANT_STATE_ACTIVE' },
        { id: 't-2', name: 'globex', state: 'TENANT_STATE_SUSPENDED' },
      ],
      total: 2,
    }),
    CreateTenant: vi.fn().mockResolvedValue({ tenant: { id: 't-3', name: 'initech' } }),
    DeleteTenant: vi.fn().mockResolvedValue({}),
    GetTenant: vi.fn().mockResolvedValue({
      tenant: {
        id: 't-1',
        name: 'acme',
        displayName: 'Acme Corp',
        state: 'TENANT_STATE_ACTIVE',
        createdAt: '2026-12-01T00:00:00Z',
      },
    }),
    UpdateTenant: vi.fn().mockResolvedValue({
      tenant: { id: 't-1', name: 'acme', displayName: 'Acme Inc', state: 'TENANT_STATE_ACTIVE' },
    }),
  };
}

let tenantBinding: ReturnType<typeof makeTenantBinding>;

beforeEach(() => {
  tenantBinding = makeTenantBinding();
  window.go = {
    main: { TenantBinding: tenantBinding },
  } as unknown as Window['go'];
});

afterEach(() => {
  cleanup();
  delete (window as Partial<Window>).go;
});

async function renderLoaded() {
  render(Tenants);
  await screen.findByText('acme');
}

describe('Tenants', () => {
  it('lists tenants through ListTenants on mount', async () => {
    await renderLoaded();
    expect(tenantBinding.ListTenants).toHaveBeenCalledWith(100, 0);
    expect(screen.getByText('Tenants (2)')).toBeTruthy();
    expect(screen.getByText('Acme Corp')).toBeTruthy();
    expect(screen.getByText('globex')).toBeTruthy();
    expect(screen.getByText('TENANT_STATE_SUSPENDED')).toBeTruthy();
  });

  it('shows an empty state when the server has no tenants', async () => {
    tenantBinding.ListTenants.mockResolvedValue({});
    render(Tenants);
    expect(await screen.findByText('No tenants')).toBeTruthy();
    expect(screen.getByText('Tenants (0)')).toBeTruthy();
  });

  it('creates a tenant through CreateTenant and reloads the list', async () => {
    await renderLoaded();
    tenantBinding.ListTenants.mockClear();
    await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'initech' } });
    await fireEvent.input(screen.getByLabelText('Display name'), { target: { value: 'Initech' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    await vi.waitFor(() => expect(tenantBinding.ListTenants).toHaveBeenCalledTimes(1));
    expect(tenantBinding.CreateTenant).toHaveBeenCalledWith('initech', 'Initech');
  });

  it('disables Create until a name is entered', async () => {
    await renderLoaded();
    const create = screen.getByRole('button', { name: 'Create' }) as HTMLButtonElement;
    expect(create.disabled).toBe(true);
    await fireEvent.click(create);
    expect(tenantBinding.CreateTenant).not.toHaveBeenCalled();
  });

  it('deletes a tenant through DeleteTenant with its id and reloads the list', async () => {
    await renderLoaded();
    tenantBinding.ListTenants.mockClear();
    await fireEvent.click(screen.getByRole('button', { name: 'Delete acme' }));
    await vi.waitFor(() => expect(tenantBinding.ListTenants).toHaveBeenCalledTimes(1));
    expect(tenantBinding.DeleteTenant).toHaveBeenCalledWith('t-1');
  });

  it('shows the binding error from a failed create', async () => {
    tenantBinding.CreateTenant.mockRejectedValue(new Error('tenant already exists'));
    await renderLoaded();
    await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'acme' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    expect(await screen.findByText('tenant already exists')).toBeTruthy();
  });

  it('shows the binding error instead of the list when ListTenants fails', async () => {
    tenantBinding.ListTenants.mockRejectedValue(new Error('not connected'));
    render(Tenants);
    expect(await screen.findByText('not connected')).toBeTruthy();
    expect(screen.queryByText('acme')).toBeNull();
  });

  it('shows a tenant through GetTenant with its id', async () => {
    await renderLoaded();
    await fireEvent.click(screen.getByRole('button', { name: 'View acme' }));
    const detail = await screen.findByRole('region', { name: 'Tenant acme' });
    expect(tenantBinding.GetTenant).toHaveBeenCalledWith('t-1');
    expect(within(detail).getByText('t-1')).toBeTruthy();
    expect(within(detail).getByText('2026-12-01T00:00:00Z')).toBeTruthy();
  });

  it('shows the binding error from a failed GetTenant', async () => {
    tenantBinding.GetTenant.mockRejectedValue(new Error('tenant not found'));
    await renderLoaded();
    await fireEvent.click(screen.getByRole('button', { name: 'View acme' }));
    expect(await screen.findByText('tenant not found')).toBeTruthy();
    expect(screen.queryByRole('region', { name: 'Tenant acme' })).toBeNull();
  });

  it('renames the shown tenant through UpdateTenant and reloads the list', async () => {
    await renderLoaded();
    await fireEvent.click(screen.getByRole('button', { name: 'View acme' }));
    const detail = await screen.findByRole('region', { name: 'Tenant acme' });
    tenantBinding.ListTenants.mockClear();
    await fireEvent.input(within(detail).getByLabelText('New display name'), {
      target: { value: 'Acme Inc' },
    });
    await fireEvent.click(within(detail).getByRole('button', { name: 'Rename' }));
    await vi.waitFor(() => expect(tenantBinding.ListTenants).toHaveBeenCalledTimes(1));
    expect(tenantBinding.UpdateTenant).toHaveBeenCalledWith('t-1', 'Acme Inc');
    expect(await within(detail).findByText('Acme Inc')).toBeTruthy();
  });

  it('disables Rename until a new display name is entered', async () => {
    await renderLoaded();
    await fireEvent.click(screen.getByRole('button', { name: 'View acme' }));
    const detail = await screen.findByRole('region', { name: 'Tenant acme' });
    const rename = within(detail).getByRole('button', { name: 'Rename' }) as HTMLButtonElement;
    expect(rename.disabled).toBe(true);
    await fireEvent.click(rename);
    expect(tenantBinding.UpdateTenant).not.toHaveBeenCalled();
  });
});
