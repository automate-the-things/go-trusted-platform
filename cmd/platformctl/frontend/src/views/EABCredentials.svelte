<script lang="ts">
  // Desktop view of the EAB (ACME External Account Binding) service: every
  // EABService operation goes through the Go EABBinding (#2050).
  import { onMount } from 'svelte';
  import { getEABBinding, type EABCredential, type ProtoTimestamp } from '../lib/wails';

  const statusNames = ['UNSPECIFIED', 'ACTIVE', 'REVOKED', 'EXPIRED', 'USED'];

  let tenant = $state('');
  let activeOnly = $state(false);
  let credentials = $state<EABCredential[]>([]);
  let error = $state('');
  let notice = $state('');

  let profileID = $state<number | null>(null);
  let createTenant = $state('');
  let expiresIn = $state<number | null>(null);
  let hmacLength = $state<number | null>(null);
  let created = $state<EABCredential | null>(null);

  let lookupID = $state<number | null>(null);
  let lookupKeyID = $state('');
  let found = $state<EABCredential | null>(null);

  let validateKeyID = $state('');
  let validateHMAC = $state('');
  let validation = $state('');

  let qrCodes = $state<Record<number, string>>({});
  let urls = $state<Record<number, string>>({});

  function statusName(s?: number): string {
    return statusNames[s ?? 0] ?? String(s);
  }

  function when(ts?: ProtoTimestamp): string {
    return ts?.seconds ? new Date(ts.seconds * 1000).toISOString() : '-';
  }

  async function run(action: () => Promise<void>) {
    error = '';
    try {
      await action();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }

  async function load() {
    const resp = await getEABBinding().ListCredentials(tenant, activeOnly);
    credentials = resp?.credentials ?? [];
  }

  const refresh = () => run(load);

  const create = () =>
    run(async () => {
      created = await getEABBinding().CreateCredential(
        Number(profileID ?? 0),
        createTenant,
        Number(expiresIn ?? 0),
        Number(hmacLength ?? 0),
      );
      await load();
    });

  const getByID = () =>
    run(async () => {
      found = await getEABBinding().GetCredential(Number(lookupID ?? 0));
    });

  const getByKeyID = () =>
    run(async () => {
      found = await getEABBinding().GetCredentialByKeyID(lookupKeyID);
    });

  const validate = () =>
    run(async () => {
      const resp = await getEABBinding().ValidateCredential(validateKeyID, validateHMAC);
      validation = resp?.valid ? 'Valid' : `Invalid: ${resp?.error_message ?? 'unknown reason'}`;
    });

  const cleanupExpired = () =>
    run(async () => {
      const n = await getEABBinding().CleanupExpiredCredentials(tenant);
      notice = `Removed ${n} expired credentials`;
      await load();
    });

  const qrCode = (id: number) =>
    run(async () => {
      qrCodes[id] = await getEABBinding().GetCredentialQRCode(id, 0);
    });

  const enrollmentURL = (id: number) =>
    run(async () => {
      urls[id] = await getEABBinding().GetEnrollmentURL(id, '');
    });

  const markUsed = (id: number) =>
    run(async () => {
      await getEABBinding().MarkCredentialUsed(id);
      await load();
    });

  const revoke = (id: number) =>
    run(async () => {
      await getEABBinding().RevokeCredential(id, 0);
      await load();
    });

  const remove = (id: number) =>
    run(async () => {
      await getEABBinding().DeleteCredential(id);
      await load();
    });

  onMount(() => {
    refresh();
  });
</script>

<section class="eab">
  <div class="header">
    <h2>EAB Credentials</h2>
    <div class="filters">
      <label>Tenant <input bind:value={tenant} /></label>
      <label><input type="checkbox" bind:checked={activeOnly} />Active only</label>
      <button class="primary" onclick={refresh}>Refresh</button>
      <button onclick={cleanupExpired}>Clean up expired</button>
    </div>
  </div>

  {#if error}
    <div class="error-banner">{error}</div>
  {/if}
  {#if notice}
    <div class="notice">{notice}</div>
  {/if}

  <table>
    <thead>
      <tr><th>ID</th><th>Key ID</th><th>Profile</th><th>Tenant</th><th>Status</th><th>Expires</th><th></th></tr>
    </thead>
    <tbody>
      {#each credentials as cred (cred.id)}
        {@const id = Number(cred.id ?? 0)}
        <tr>
          <td>{id}</td>
          <td>{cred.key_id}</td>
          <td>{cred.profile_id ?? ''}</td>
          <td>{cred.tenant_id ?? ''}</td>
          <td>{statusName(cred.status)}</td>
          <td>{when(cred.expires_at)}</td>
          <td class="actions">
            <button aria-label={`QR code for credential ${id}`} onclick={() => qrCode(id)}>QR</button>
            <button aria-label={`Enrollment URL for credential ${id}`} onclick={() => enrollmentURL(id)}>URL</button>
            <button aria-label={`Mark credential ${id} used`} onclick={() => markUsed(id)}>Used</button>
            <button aria-label={`Revoke credential ${id}`} onclick={() => revoke(id)}>Revoke</button>
            <button aria-label={`Delete credential ${id}`} onclick={() => remove(id)}>Delete</button>
            {#if qrCodes[id]}
              <img src={qrCodes[id]} alt={`QR code for credential ${id}`} />
            {/if}
            {#if urls[id]}
              <code>{urls[id]}</code>
            {/if}
          </td>
        </tr>
      {:else}
        <tr><td colspan="7" class="empty">No credentials</td></tr>
      {/each}
    </tbody>
  </table>

  <div class="forms">
    <form onsubmit={(e) => { e.preventDefault(); create(); }}>
      <h3>Create</h3>
      <label>Profile ID <input type="number" min="1" bind:value={profileID} /></label>
      <label>Credential tenant <input bind:value={createTenant} /></label>
      <label>Expires in (seconds) <input type="number" min="0" bind:value={expiresIn} /></label>
      <label>HMAC key length <input type="number" min="0" bind:value={hmacLength} /></label>
      <button type="submit" class="primary">Create</button>
      {#if created}
        <p>Key ID <code>{created.key_id}</code>, HMAC key (shown once) <code>{created.hmac_key}</code></p>
      {/if}
    </form>

    <form onsubmit={(e) => e.preventDefault()}>
      <h3>Look up</h3>
      <label>Credential ID <input type="number" min="1" bind:value={lookupID} /></label>
      <button type="button" onclick={getByID}>Get by ID</button>
      <label>Key ID <input bind:value={lookupKeyID} /></label>
      <button type="button" onclick={getByKeyID}>Get by key ID</button>
      {#if found}
        <p><code>{found.key_id}</code> {statusName(found.status)}, expires {when(found.expires_at)}</p>
      {/if}
    </form>

    <form onsubmit={(e) => { e.preventDefault(); validate(); }}>
      <h3>Validate</h3>
      <label>Validate key ID <input bind:value={validateKeyID} /></label>
      <label>HMAC key <input type="password" bind:value={validateHMAC} /></label>
      <button type="submit">Validate</button>
      {#if validation}
        <p>{validation}</p>
      {/if}
    </form>
  </div>
</section>

<style>
  .eab {
    padding: 24px;
    overflow-y: auto;
  }

  .header, .filters, .actions {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .header {
    justify-content: space-between;
    margin-bottom: 16px;
  }

  .error-banner, .notice, .empty {
    padding: 12px;
    color: var(--text-secondary);
  }

  .error-banner {
    border: 1px solid var(--error);
    border-radius: 8px;
    color: var(--error);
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

  .actions img {
    width: 96px;
    height: 96px;
  }

  .forms {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
    gap: 16px;
    margin-top: 24px;
  }

  form {
    display: flex;
    flex-direction: column;
    gap: 8px;
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 16px;
  }
</style>
