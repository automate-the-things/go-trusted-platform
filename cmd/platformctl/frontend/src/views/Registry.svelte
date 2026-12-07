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
</style>
