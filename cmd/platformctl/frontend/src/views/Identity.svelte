<script lang="ts">
  // Device identity through the desktop IDevID binding (row #2055):
  // HasIDevID, HasIAK, GetDeviceAttributes, GenerateIAK, DeleteIAK and
  // InstallIDevIDCertificate.
  import Sidebar from '../components/Sidebar.svelte';
  import StatusBar from '../components/StatusBar.svelte';
  import { getIDevIDBinding } from '../lib/wails';
  import { onMount } from 'svelte';

  let loading = $state(true);
  let loadError = $state<string | null>(null);
  let hasIDevID = $state(false);
  let hasIAK = $state(false);
  let attributes = $state<Record<string, string>>({});

  let busy = $state(false);
  let actionError = $state<string | null>(null);
  let actionMessage = $state<string | null>(null);
  let certificatePEM = $state('');

  function message(e: unknown): string {
    return e instanceof Error ? e.message : String(e);
  }

  async function refresh() {
    loading = true;
    loadError = null;
    try {
      const b = getIDevIDBinding();
      const [idevid, iak, attrs] = await Promise.all([
        b.HasIDevID(),
        b.HasIAK(),
        b.GetDeviceAttributes(),
      ]);
      hasIDevID = idevid?.exists === true;
      hasIAK = iak?.exists === true;
      attributes = attrs?.attributes ?? {};
    } catch (e) {
      loadError = message(e);
    } finally {
      loading = false;
    }
  }

  async function run(action: () => Promise<unknown>, done: string) {
    busy = true;
    actionError = null;
    actionMessage = null;
    try {
      await action();
      actionMessage = done;
      const iak = await getIDevIDBinding().HasIAK();
      hasIAK = iak?.exists === true;
      const idevid = await getIDevIDBinding().HasIDevID();
      hasIDevID = idevid?.exists === true;
    } catch (e) {
      actionError = message(e);
    } finally {
      busy = false;
    }
  }

  function generateIAK() {
    return run(() => getIDevIDBinding().GenerateIAK(), 'IAK generated');
  }

  function deleteIAK() {
    return run(() => getIDevIDBinding().DeleteIAK(), 'IAK deleted');
  }

  function installIDevIDCertificate() {
    // A PEM is ASCII; Go decodes the []byte parameter from base64.
    const encoded = btoa(certificatePEM);
    return run(
      () => getIDevIDBinding().InstallIDevIDCertificate(encoded),
      'IDevID certificate installed',
    );
  }

  onMount(() => {
    refresh();
  });
</script>

<div class="layout">
  <Sidebar />
  <main class="content">
    <div class="header">
      <h2>Identity</h2>
      <button class="primary" onclick={() => refresh()}>Refresh</button>
    </div>

    {#if loading}
      <div class="loading">Loading...</div>
    {:else if loadError}
      <div class="error-banner">{loadError}</div>
    {:else}
      {#if actionError}
        <div class="error-banner" role="alert">{actionError}</div>
      {/if}
      {#if actionMessage}
        <div class="notice" role="status">{actionMessage}</div>
      {/if}
      <div class="cards">
        <div class="card">
          <h3>Keys</h3>
          <div class="card-body">
            <div class="stat">
              <span class="stat-label">IDevID</span>
              <span class="stat-value" data-testid="idevid-exists">{hasIDevID ? 'Present' : 'Absent'}</span>
            </div>
            <div class="stat">
              <span class="stat-label">IAK</span>
              <span class="stat-value" data-testid="iak-exists">{hasIAK ? 'Present' : 'Absent'}</span>
            </div>
            <div class="actions">
              <button disabled={busy} onclick={generateIAK}>Generate IAK</button>
              <button disabled={busy} onclick={deleteIAK}>Delete IAK</button>
            </div>
          </div>
        </div>

        <div class="card">
          <h3>Device attributes</h3>
          <div class="card-body">
            {#each Object.entries(attributes) as [name, value]}
              <div class="stat">
                <span class="stat-label">{name}</span>
                <span class="stat-value">{value}</span>
              </div>
            {/each}
            {#if Object.keys(attributes).length === 0}
              <div class="empty">No attributes reported</div>
            {/if}
          </div>
        </div>

        <div class="card wide">
          <h3>IDevID certificate</h3>
          <div class="card-body">
            <label for="idevid-cert-pem">IDevID certificate (PEM)</label>
            <textarea id="idevid-cert-pem" rows="6" bind:value={certificatePEM}></textarea>
            <div class="actions">
              <button
                disabled={busy || certificatePEM.trim() === ''}
                onclick={installIDevIDCertificate}
              >Install IDevID certificate</button>
            </div>
          </div>
        </div>
      </div>
    {/if}
  </main>
  <StatusBar />
</div>

<style>
  .layout { display: flex; flex: 1; overflow: hidden; }
  .content { flex: 1; padding: 24px; overflow-y: auto; }
  .header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 24px;
  }
  .loading, .error-banner, .empty, .notice {
    padding: 16px;
    text-align: center;
    color: var(--text-secondary);
  }
  .error-banner {
    background: rgba(239, 68, 68, 0.1);
    border: 1px solid var(--error);
    border-radius: 8px;
    color: var(--error);
    margin-bottom: 16px;
  }
  .notice { color: var(--success); margin-bottom: 16px; }
  .cards {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
    gap: 16px;
  }
  .card {
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 20px;
  }
  .card.wide { grid-column: 1 / -1; }
  .card h3 {
    font-size: 15px;
    font-weight: 600;
    margin-bottom: 16px;
    color: var(--text-secondary);
  }
  .card-body { display: flex; flex-direction: column; gap: 12px; }
  .stat { display: flex; justify-content: space-between; }
  .stat-label { color: var(--text-secondary); font-size: 13px; }
  .stat-value { font-weight: 500; }
  .actions { display: flex; gap: 8px; }
  textarea { font-family: monospace; font-size: 12px; }
</style>
