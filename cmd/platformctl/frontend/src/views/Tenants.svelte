<script lang="ts">
  import { onMount } from 'svelte';
  import { getTenantBinding } from '../lib/wails';

  interface TenantRow {
    id?: string;
    name?: string;
    displayName?: string;
    state?: string;
    createdAt?: string;
  }

  // One page of tenants; the server caps a page, this view does not page.
  const PAGE_LIMIT = 100;

  let tenants = $state<TenantRow[]>([]);
  let loading = $state(false);
  let error = $state<string | null>(null);
  let actionError = $state<string | null>(null);
  let busy = $state(false);
  let name = $state('');
  let displayName = $state('');
  let selected = $state<TenantRow | null>(null);
  let newDisplayName = $state('');

  function message(err: unknown): string {
    return err instanceof Error ? err.message : String(err);
  }

  async function load() {
    loading = true;
    error = null;
    try {
      const resp = await getTenantBinding().ListTenants(PAGE_LIMIT, 0);
      tenants = (resp?.tenants as TenantRow[] | undefined) ?? [];
    } catch (err) {
      error = message(err);
      tenants = [];
    } finally {
      loading = false;
    }
  }

  async function create(event: SubmitEvent) {
    event.preventDefault();
    const trimmed = name.trim();
    if (!trimmed || busy) return;
    busy = true;
    actionError = null;
    try {
      await getTenantBinding().CreateTenant(trimmed, displayName.trim());
      name = '';
      displayName = '';
      await load();
    } catch (err) {
      actionError = message(err);
    } finally {
      busy = false;
    }
  }

  async function remove(tenant: TenantRow) {
    if (!tenant.id || busy) return;
    busy = true;
    actionError = null;
    try {
      await getTenantBinding().DeleteTenant(tenant.id);
      await load();
    } catch (err) {
      actionError = message(err);
    } finally {
      busy = false;
    }
  }

  async function view(tenant: TenantRow) {
    if (!tenant.id || busy) return;
    busy = true;
    actionError = null;
    try {
      const resp = await getTenantBinding().GetTenant(tenant.id);
      selected = (resp?.tenant as TenantRow | undefined) ?? null;
      newDisplayName = '';
    } catch (err) {
      actionError = message(err);
      selected = null;
    } finally {
      busy = false;
    }
  }

  async function rename(event: SubmitEvent) {
    event.preventDefault();
    const trimmed = newDisplayName.trim();
    if (!selected?.id || !trimmed || busy) return;
    busy = true;
    actionError = null;
    try {
      const resp = await getTenantBinding().UpdateTenant(selected.id, trimmed);
      selected = (resp?.tenant as TenantRow | undefined) ?? { ...selected, displayName: trimmed };
      newDisplayName = '';
      await load();
    } catch (err) {
      actionError = message(err);
    } finally {
      busy = false;
    }
  }

  onMount(() => {
    load();
  });
</script>

<section class="tenants">
  <div class="header">
    <h2>Tenants ({tenants.length})</h2>
  </div>

  <form class="create" onsubmit={create}>
    <label>
      Name
      <input bind:value={name} placeholder="acme" />
    </label>
    <label>
      Display name
      <input bind:value={displayName} placeholder="Acme Corp" />
    </label>
    <button type="submit" disabled={busy || !name.trim()}>Create</button>
  </form>

  {#if actionError}
    <div class="error-banner">{actionError}</div>
  {/if}

  {#if selected}
    <section class="detail" aria-label={`Tenant ${selected.name ?? selected.id}`}>
      <dl>
        <dt>ID</dt>
        <dd>{selected.id}</dd>
        <dt>Name</dt>
        <dd>{selected.name}</dd>
        <dt>Display name</dt>
        <dd>{selected.displayName ?? ''}</dd>
        <dt>State</dt>
        <dd>{selected.state ?? ''}</dd>
        {#if selected.createdAt}
          <dt>Created</dt>
          <dd>{selected.createdAt}</dd>
        {/if}
      </dl>
      <form class="create" onsubmit={rename}>
        <label>
          New display name
          <input bind:value={newDisplayName} placeholder={selected.displayName ?? ''} />
        </label>
        <button type="submit" disabled={busy || !newDisplayName.trim()}>Rename</button>
      </form>
    </section>
  {/if}

  {#if loading}
    <div class="loading">Loading...</div>
  {:else if error}
    <div class="error-banner">{error}</div>
  {:else if tenants.length === 0}
    <div class="empty">No tenants</div>
  {:else}
    <div class="list">
      {#each tenants as tenant (tenant.id ?? tenant.name)}
        <div class="row">
          <span class="name">{tenant.name}</span>
          {#if tenant.displayName}
            <span class="display">{tenant.displayName}</span>
          {/if}
          <span class="state">{tenant.state ?? ''}</span>
          <button
            aria-label={`View ${tenant.name}`}
            disabled={busy || !tenant.id}
            onclick={() => view(tenant)}
          >
            View
          </button>
          <button
            aria-label={`Delete ${tenant.name}`}
            disabled={busy || !tenant.id}
            onclick={() => remove(tenant)}
          >
            Delete
          </button>
        </div>
      {/each}
    </div>
  {/if}
</section>

<style>
  .header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin: 24px 0 16px;
  }

  .create {
    display: flex;
    gap: 12px;
    align-items: flex-end;
    margin-bottom: 16px;
  }

  .create label {
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: 13px;
    color: var(--text-secondary);
  }

  .detail {
    padding: 12px 16px;
    margin-bottom: 16px;
    border: 1px solid var(--border);
    border-radius: 8px;
  }

  .detail dl {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: 4px 12px;
    margin: 0 0 12px;
    font-size: 13px;
  }

  .detail dt {
    color: var(--text-secondary);
  }

  .loading, .error-banner, .empty {
    padding: 16px;
    text-align: center;
    color: var(--text-secondary);
  }

  .error-banner {
    background: rgba(239, 68, 68, 0.1);
    border: 1px solid var(--error);
    border-radius: 8px;
    color: var(--error);
    margin-bottom: 12px;
  }

  .list {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .row {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 8px 0;
    border-bottom: 1px solid var(--border);
  }

  .row:last-child {
    border-bottom: none;
  }

  .name {
    font-weight: 500;
  }

  .display {
    flex: 1;
    color: var(--text-secondary);
  }

  .state {
    font-size: 12px;
    font-weight: 600;
    padding: 2px 8px;
    border-radius: 4px;
    background: var(--bg-secondary);
  }

  .row button {
    font-size: 12px;
    padding: 4px 8px;
    background: var(--bg-secondary);
    color: var(--text-primary);
    border: 1px solid var(--border);
  }
</style>
