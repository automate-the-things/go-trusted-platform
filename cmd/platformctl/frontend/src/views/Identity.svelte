<script lang="ts">
  // Device identity through the desktop IDevID binding (row #2055):
  // HasIDevID, HasIAK, GetDeviceAttributes, GenerateIAK,
  // InstallIDevIDCertificate, CreateIAKCSR, InstallIAKCertificate,
  // DeleteIAKCertificate, CreateLDevID, FlushTransientContexts and
  // ActivateCredential. DeleteIAK has no control here: the daemon refuses
  // it with FailedPrecondition on every transport.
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
  let iakCommonName = $state('');
  let iakCSR = $state('');
  let iakCertificatePEM = $state('');
  let ldevidCommonName = $state('');
  let credentialBlob = $state('');
  let credentialSecret = $state('');
  let activatedSecret = $state('');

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

  async function run(action: () => Promise<unknown>, done: string | (() => string)) {
    busy = true;
    actionError = null;
    actionMessage = null;
    try {
      await action();
      actionMessage = typeof done === 'function' ? done() : done;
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

  // A destructive write (it replaces, deletes or flushes TPM state) runs only
  // after the operator confirms it.
  type Pending = { prompt: string; perform: () => Promise<unknown> };
  let pending = $state<Pending | null>(null);

  function ask(prompt: string, perform: () => Promise<unknown>) {
    actionError = null;
    actionMessage = null;
    pending = { prompt, perform };
  }

  function confirmPending() {
    const p = pending;
    pending = null;
    if (p) {
      return p.perform();
    }
  }

  function cancelPending() {
    pending = null;
  }

  function generateIAK() {
    return run(() => getIDevIDBinding().GenerateIAK(), 'IAK generated');
  }

  function installIDevIDCertificate() {
    // A PEM is ASCII; Go decodes the []byte parameter from base64.
    const encoded = btoa(certificatePEM);
    return run(
      () => getIDevIDBinding().InstallIDevIDCertificate(encoded),
      'IDevID certificate installed',
    );
  }

  function createIAKCSR() {
    return run(async () => {
      const resp = await getIDevIDBinding().CreateIAKCSR(iakCommonName.trim());
      // The Go []byte answers base64-encoded; a PEM is ASCII.
      iakCSR = resp?.csrPem ? atob(resp.csrPem) : '';
    }, 'IAK CSR created');
  }

  function installIAKCertificate() {
    const encoded = btoa(iakCertificatePEM);
    return run(
      () => getIDevIDBinding().InstallIAKCertificate(encoded),
      'IAK certificate installed',
    );
  }

  function deleteIAKCertificate() {
    return run(() => getIDevIDBinding().DeleteIAKCertificate(), 'IAK certificate deleted');
  }

  function createLDevID() {
    return run(() => getIDevIDBinding().CreateLDevID(ldevidCommonName.trim()), 'LDevID created');
  }

  function flushTransientContexts() {
    let flushed = 0;
    return run(
      async () => {
        // protojson omits a zero count.
        flushed = (await getIDevIDBinding().FlushTransientContexts())?.flushedCount ?? 0;
      },
      () => `Flushed ${flushed} transient contexts`,
    );
  }

  function activateCredential() {
    // Both inputs are already base64, as the Go []byte parameters expect.
    return run(async () => {
      const resp = await getIDevIDBinding().ActivateCredential(
        credentialBlob.trim(),
        credentialSecret.trim(),
      );
      activatedSecret = resp?.decryptedSecret ?? '';
    }, 'Credential activated');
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
      {#if pending}
        <div class="confirm" role="alertdialog" aria-label="Confirm" aria-describedby="confirm-prompt">
          <span id="confirm-prompt">{pending.prompt}</span>
          <div class="actions">
            <button class="primary" disabled={busy} onclick={confirmPending}>Confirm</button>
            <button onclick={cancelPending}>Cancel</button>
          </div>
        </div>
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
              <button
                disabled={busy || hasIAK}
                title={hasIAK ? 'The TPM already holds an IAK; the daemon refuses another.' : undefined}
                onclick={() => ask('Generate an IAK? The TPM holds none; the daemon refuses this once one is held.', generateIAK)}
              >Generate IAK</button>
            </div>
            {#if hasIAK}
              <p class="hint" data-testid="generate-iak-reason">
                Generate IAK is off: the TPM already holds an IAK, and the daemon refuses another.
              </p>
            {/if}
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
                onclick={() =>
                  ask('Install this IDevID certificate? It replaces the installed one.', installIDevIDCertificate)}
              >Install IDevID certificate</button>
            </div>
          </div>
        </div>

        <div class="card wide">
          <h3>IAK certificate</h3>
          <div class="card-body">
            <label for="iak-csr-cn">IAK CSR common name</label>
            <input id="iak-csr-cn" type="text" bind:value={iakCommonName} />
            <div class="actions">
              <button disabled={busy} onclick={createIAKCSR}>Create IAK CSR</button>
            </div>
            {#if iakCSR}
              <pre data-testid="iak-csr">{iakCSR}</pre>
            {/if}
            <label for="iak-cert-pem">IAK certificate (PEM)</label>
            <textarea id="iak-cert-pem" rows="6" bind:value={iakCertificatePEM}></textarea>
            <div class="actions">
              <button
                disabled={busy || iakCertificatePEM.trim() === ''}
                onclick={() =>
                  ask('Install this IAK certificate? It replaces the installed one.', installIAKCertificate)}
              >Install IAK certificate</button>
              <button
                disabled={busy}
                onclick={() => ask('Delete the IAK certificate?', deleteIAKCertificate)}
              >Delete IAK certificate</button>
            </div>
          </div>
        </div>

        <div class="card">
          <h3>LDevID</h3>
          <div class="card-body">
            <label for="ldevid-cn">LDevID common name</label>
            <input id="ldevid-cn" type="text" bind:value={ldevidCommonName} />
            <div class="actions">
              <button
                disabled={busy || ldevidCommonName.trim() === ''}
                onclick={createLDevID}
              >Create LDevID</button>
            </div>
          </div>
        </div>

        <div class="card">
          <h3>TPM contexts</h3>
          <div class="card-body">
            <div class="actions">
              <button
                disabled={busy}
                onclick={() =>
                  ask('Flush every transient TPM context? Loaded transient keys are lost.', flushTransientContexts)}
              >Flush transient contexts</button>
            </div>
          </div>
        </div>

        <div class="card wide">
          <h3>Credential activation</h3>
          <div class="card-body">
            <label for="credential-blob">Credential blob (base64)</label>
            <textarea id="credential-blob" rows="3" bind:value={credentialBlob}></textarea>
            <label for="credential-secret">Encrypted secret (base64)</label>
            <textarea id="credential-secret" rows="3" bind:value={credentialSecret}></textarea>
            <div class="actions">
              <button
                disabled={busy || credentialBlob.trim() === '' || credentialSecret.trim() === ''}
                onclick={activateCredential}
              >Activate credential</button>
            </div>
            {#if activatedSecret}
              <div class="stat">
                <span class="stat-label">Decrypted secret (base64)</span>
                <span class="stat-value" data-testid="activated-secret">{activatedSecret}</span>
              </div>
            {/if}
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
  .confirm {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    padding: 12px 16px;
    margin-bottom: 16px;
    border: 1px solid var(--error);
    border-radius: 8px;
  }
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
  textarea, pre { font-family: monospace; font-size: 12px; }
  pre { white-space: pre-wrap; word-break: break-all; }
</style>
