<script lang="ts">
  // platformctl desktop view for RegistryService (row #2063).
  // Status is served by RegistryBinding.Status (bindings_registry.go).
  import { onMount } from 'svelte';
  import { getRegistryBinding } from '../lib/wails';

  let status = $state<Record<string, unknown> | null>(null);
  let loading = $state(false);
  let error = $state<string | null>(null);

  async function refresh() {
    loading = true;
    error = null;
    try {
      status = await getRegistryBinding().Status();
    } catch (e) {
      status = null;
      error = e instanceof Error ? e.message : String(e);
    } finally {
      loading = false;
    }
  }

  // List: RegistryBinding.List(repository, limit, offset), first page.
  const LIST_LIMIT = 50;
  let repository = $state('');
  let listedRepository = $state('');
  let artifacts = $state<Record<string, unknown>[] | null>(null);
  let total = $state(0);
  let listing = $state(false);
  let listError = $state<string | null>(null);

  async function listArtifacts() {
    const name = repository.trim();
    if (!name) return;
    listing = true;
    listError = null;
    try {
      const resp = await getRegistryBinding().List(name, LIST_LIMIT, 0);
      const items = Array.isArray(resp.artifacts) ? (resp.artifacts as Record<string, unknown>[]) : [];
      artifacts = items;
      total = typeof resp.total === 'number' ? resp.total : items.length;
      listedRepository = name;
    } catch (e) {
      artifacts = null;
      listError = e instanceof Error ? e.message : String(e);
    } finally {
      listing = false;
    }
  }

  onMount(() => {
    refresh();
  });
</script>

<section class="registry">
  <div class="header">
    <h2>Registry</h2>
    <button class="primary" onclick={() => refresh()}>Refresh</button>
  </div>

  {#if loading && !status}
    <div class="loading">Loading...</div>
  {:else if error}
    <div class="error-banner">{error}</div>
  {:else if status}
    <div class="card">
      <h3>Status</h3>
      <div class="card-body">
        <div class="stat">
          <span class="stat-label">Health</span>
          <span class="stat-value">{String(status.health ?? 'Unknown')}</span>
        </div>
        <div class="stat">
          <span class="stat-label">Version</span>
          <span class="stat-value">{String(status.version ?? 'Unknown')}</span>
        </div>
        <div class="stat">
          <span class="stat-label">Mode</span>
          <span class="stat-value">{status.readOnly === true ? 'Read-only' : 'Read-write'}</span>
        </div>
      </div>
    </div>
  {/if}

  <div class="card artifacts">
    <h3>Artifacts</h3>
    <form
      class="list-form"
      onsubmit={(e) => {
        e.preventDefault();
        listArtifacts();
      }}
    >
      <label for="registry-repository">Repository</label>
      <input id="registry-repository" type="text" placeholder="platform/agent" bind:value={repository} />
      <button type="submit" class="primary" disabled={listing || !repository.trim()}>List</button>
    </form>

    {#if listError}
      <div class="error-banner">{listError}</div>
    {:else if artifacts}
      {#if artifacts.length === 0}
        <div class="loading">No artifacts in {listedRepository}</div>
      {:else}
        <div class="list-total">{total} artifacts</div>
        <table>
          <thead>
            <tr><th>Tag</th><th>Digest</th><th>Size</th></tr>
          </thead>
          <tbody>
            {#each artifacts as artifact, i (String(artifact.digest ?? i))}
              <tr>
                <td>{String(artifact.tag ?? '')}</td>
                <td class="mono">{String(artifact.digest ?? '')}</td>
                <td>{String(artifact.size ?? '')}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      {/if}
    {/if}
  </div>
</section>

<style>
  .registry {
    flex: 1;
    padding: 24px;
    overflow-y: auto;
  }

  .header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 24px;
  }

  .loading, .error-banner {
    padding: 16px;
    text-align: center;
    color: var(--text-secondary);
  }

  .error-banner {
    background: rgba(239, 68, 68, 0.1);
    border: 1px solid var(--error);
    border-radius: 8px;
    color: var(--error);
  }

  .card {
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 20px;
  }

  .card h3 {
    font-size: 15px;
    font-weight: 600;
    margin-bottom: 16px;
    color: var(--text-secondary);
  }

  .card-body {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .stat {
    display: flex;
    justify-content: space-between;
  }

  .stat-label {
    color: var(--text-secondary);
    font-size: 13px;
  }

  .stat-value {
    font-weight: 500;
  }

  .artifacts {
    margin-top: 16px;
  }

  .list-form {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-bottom: 12px;
  }

  .list-form input {
    flex: 1;
  }

  .list-total {
    color: var(--text-secondary);
    font-size: 13px;
    margin-bottom: 8px;
  }

  table {
    width: 100%;
    border-collapse: collapse;
  }

  th, td {
    text-align: left;
    padding: 6px 8px;
    border-bottom: 1px solid var(--border);
  }

  .mono {
    font-family: monospace;
    font-size: 12px;
  }
</style>
