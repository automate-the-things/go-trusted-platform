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

  // List: RegistryBinding.List(repository, limit, offset), first page; Load more pages on.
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

  // Load more: the next page starts at the number of rows already loaded.
  async function loadMore() {
    const loaded = artifacts;
    if (!loaded || listing) return;
    listing = true;
    listError = null;
    try {
      const resp = await getRegistryBinding().List(listedRepository, LIST_LIMIT, loaded.length);
      const items = Array.isArray(resp.artifacts) ? (resp.artifacts as Record<string, unknown>[]) : [];
      artifacts = [...loaded, ...items];
      if (typeof resp.total === 'number') total = resp.total;
      // An empty page means the server has nothing more, whatever total said;
      // stop offering Load more rather than repeat the same request.
      if (items.length === 0) total = artifacts.length;
    } catch (e) {
      listError = e instanceof Error ? e.message : String(e);
    } finally {
      listing = false;
    }
  }

  // Inspect: RegistryBinding.Inspect(repository, reference, digest) for one listed artifact.
  let detail = $state<Record<string, unknown> | null>(null);
  let inspecting = $state(false);
  let inspectError = $state<string | null>(null);

  async function inspectArtifact(artifact: Record<string, unknown>) {
    inspecting = true;
    inspectError = null;
    try {
      const resp = await getRegistryBinding().Inspect(
        listedRepository,
        String(artifact.tag ?? ''),
        String(artifact.digest ?? ''),
      );
      const d = resp.detail;
      detail = d && typeof d === 'object' ? (d as Record<string, unknown>) : {};
    } catch (e) {
      detail = null;
      inspectError = e instanceof Error ? e.message : String(e);
    } finally {
      inspecting = false;
    }
  }

  function detailArtifact(d: Record<string, unknown>): Record<string, unknown> {
    const a = d.artifact;
    return a && typeof a === 'object' ? (a as Record<string, unknown>) : {};
  }

  function detailTags(d: Record<string, unknown>): string {
    return Array.isArray(d.tags) ? d.tags.map(String).join(', ') : '';
  }

  function signatureCount(d: Record<string, unknown>): string {
    const n = Array.isArray(d.signatures) ? d.signatures.length : 0;
    return `${n} signature${n === 1 ? '' : 's'}`;
  }

  // Delete: RegistryBinding.Delete(repository, reference, digest), after an inline confirm.
  let pendingDelete = $state<Record<string, unknown> | null>(null);
  let deleting = $state(false);
  let deleteError = $state<string | null>(null);
  // A read-only registry refuses deletes: gate the control with that reason.
  const readOnly = $derived(status?.readOnly === true);

  async function deleteArtifact() {
    const artifact = pendingDelete;
    if (!artifact) return;
    deleting = true;
    deleteError = null;
    const digest = String(artifact.digest ?? '');
    const tag = String(artifact.tag ?? '');
    try {
      await getRegistryBinding().Delete(listedRepository, tag, digest);
      if (artifacts) {
        artifacts = artifacts.filter((a) => String(a.digest ?? '') !== digest || String(a.tag ?? '') !== tag);
        total = Math.max(0, total - 1);
      }
      if (detail && String(detailArtifact(detail).digest ?? '') === digest) {
        detail = null;
      }
      pendingDelete = null;
    } catch (e) {
      deleteError = e instanceof Error ? e.message : String(e);
      pendingDelete = null;
    } finally {
      deleting = false;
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
    {/if}
    {#if artifacts}
      {#if artifacts.length === 0}
        <div class="loading">No artifacts in {listedRepository}</div>
      {:else}
        <div class="list-total">{total} artifacts</div>
        <table>
          <thead>
            <tr><th>Tag</th><th>Digest</th><th>Size</th><th></th></tr>
          </thead>
          <tbody>
            {#each artifacts as artifact, i (`${String(artifact.digest ?? i)} ${String(artifact.tag ?? '')}`)}
              <tr>
                <td>{String(artifact.tag ?? '')}</td>
                <td class="mono">{String(artifact.digest ?? '')}</td>
                <td>{String(artifact.size ?? '')}</td>
                <td>
                  <button
                    aria-label={`Inspect ${String(artifact.tag || artifact.digest || '')}`}
                    disabled={inspecting}
                    onclick={() => inspectArtifact(artifact)}>Inspect</button
                  >
                  <button
                    class="danger"
                    aria-label={`Delete ${String(artifact.tag || artifact.digest || '')}`}
                    disabled={deleting || readOnly}
                    title={readOnly ? 'The registry is read-only' : undefined}
                    onclick={() => {
                      if (readOnly) return;
                      deleteError = null;
                      pendingDelete = artifact;
                    }}>Delete</button
                  >
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
        {#if artifacts.length < total}
          <button class="load-more" disabled={listing} onclick={() => loadMore()}>Load more</button>
        {/if}
      {/if}
    {/if}

    {#if pendingDelete}
      <div class="confirm" role="alert">
        <span>Delete {listedRepository}@{String(pendingDelete.digest ?? '')}?</span>
        <button class="danger" disabled={deleting} onclick={() => deleteArtifact()}>Confirm delete</button>
        <button disabled={deleting} onclick={() => (pendingDelete = null)}>Cancel</button>
      </div>
    {/if}
    {#if deleteError}
      <div class="error-banner">{deleteError}</div>
    {/if}
  </div>

  {#if inspectError}
    <div class="error-banner detail">{inspectError}</div>
  {:else if detail}
    {@const a = detailArtifact(detail)}
    <div class="card detail">
      <h3>Artifact {String(a.repository ?? listedRepository)}@{String(a.digest ?? '')}</h3>
      <div class="card-body">
        <div class="stat">
          <span class="stat-label">Type</span>
          <span class="stat-value">{String(a.type ?? 'Unknown')}</span>
        </div>
        <div class="stat">
          <span class="stat-label">State</span>
          <span class="stat-value">{String(a.state ?? 'Unknown')}</span>
        </div>
        <div class="stat">
          <span class="stat-label">Platform</span>
          <span class="stat-value">{`${String(a.os ?? '')}/${String(a.architecture ?? '')}`}</span>
        </div>
        <div class="stat">
          <span class="stat-label">Tags</span>
          <span class="stat-value">{detailTags(detail)}</span>
        </div>
        <div class="stat">
          <span class="stat-label">Signatures</span>
          <span class="stat-value">{signatureCount(detail)}</span>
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

  .artifacts {
    margin-top: 16px;
  }

  .detail {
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

  .confirm {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-top: 12px;
  }

  .confirm span {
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

  .load-more {
    margin-top: 12px;
  }

  .mono {
    font-family: monospace;
    font-size: 12px;
  }
</style>
