<script lang="ts">
  // Desktop view of the EAB (ACME External Account Binding) service: every
  // EABService operation goes through the Go EABBinding (#2050).
  import { onMount } from 'svelte';
  import {
    getEABBinding,
    type EABCapability,
    type EABCredential,
    type ProtoTimestamp,
  } from '../lib/wails';

  const statusNames = ['UNSPECIFIED', 'ACTIVE', 'REVOKED', 'EXPIRED', 'USED'];

  // Operation names, as the web page's EAB view names them in its
  // capability gate. The desktop gate itself is connection-level: the
  // binding enables every operation when the connection serves EAB and does
  // not read the server's per-operation answer, so a server-side refusal
  // (not-configured, blocked) shows when the call is made.
  const LIST_OP = 'GET /api/v1/eab/credentials';
  const CREATE_OP = 'POST /api/v1/eab/credentials';
  const GET_OP = 'GET /api/v1/eab/credentials/{id:[0-9]+}';
  const REVOKE_OP = 'POST /api/v1/eab/credentials/{id:[0-9]+}/revoke';
  const DELETE_OP = 'DELETE /api/v1/eab/credentials/{id:[0-9]+}';
  const KEY_OP = 'GET /api/v1/eab/credentials/key/{key}';
  const VALIDATE_OP = 'POST /api/v1/eab/credentials/validate';
  const QRCODE_OP = 'GET /api/v1/eab/credentials/{id:[0-9]+}/qrcode';
  const URL_OP = 'GET /api/v1/eab/credentials/{id:[0-9]+}/url';
  const USED_OP = 'POST /api/v1/eab/credentials/{id:[0-9]+}/used';
  const CLEANUP_OP = 'POST /api/v1/eab/credentials/cleanup';

  let tenant = $state('');
  let activeOnly = $state(false);
  let credentials = $state<EABCredential[]>([]);
  let error = $state('');
  let notice = $state('');
  // The connection-level gate from the binding (not the server's
  // per-operation answer). Until it arrives every control stays disabled.
  let capabilities = $state<Record<string, EABCapability> | null>(null);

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

  function can(op: string): boolean {
    return capabilities?.[op]?.enabled === true;
  }

  // why is the binding's reason for a refused control (no connection, or no
  // EAB service on it), shown as its title and in the view's refusal list.
  function why(op: string): string | undefined {
    if (can(op)) return undefined;
    if (!capabilities) return 'Checking the server for this operation';
    return capabilities[op]?.reason || 'The server does not offer this operation';
  }

  function statusName(s?: number): string {
    return statusNames[s ?? 0] ?? String(s);
  }

  function when(ts?: ProtoTimestamp): string {
    return ts?.seconds ? new Date(ts.seconds * 1000).toISOString() : '-';
  }

  async function run(action: () => Promise<void>) {
    error = '';
    // A notice belongs to the action that set it; the next action clears it.
    notice = '';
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

  const cleanupExpired = () => {
    const t = tenant.trim();
    const question = t
      ? `Delete the expired EAB credentials of tenant ${t}?`
      : 'Delete the expired EAB credentials of every tenant?';
    if (!window.confirm(question)) return;
    return run(async () => {
      const n = await getEABBinding().CleanupExpiredCredentials(t);
      notice = `Removed ${n} expired credentials`;
      await load();
    });
  };

  const qrCode = (id: number) =>
    run(async () => {
      qrCodes[id] = await getEABBinding().GetCredentialQRCode(id, 256);
    });

  const enrollmentURL = (id: number) =>
    run(async () => {
      urls[id] = await getEABBinding().GetEnrollmentURL(id, '');
    });

  const markUsed = (cred: EABCredential) => {
    if (!window.confirm(`Mark EAB credential ${cred.key_id} used? ACME clients can no longer bind with it.`)) return;
    return run(async () => {
      await getEABBinding().MarkCredentialUsed(Number(cred.id ?? 0));
      await load();
    });
  };

  const revoke = (cred: EABCredential) => {
    if (!window.confirm(`Revoke EAB credential ${cred.key_id}? ACME clients can no longer bind with it.`)) return;
    return run(async () => {
      // The server records the caller as the revoker; the revoker ID sent
      // here (0) is not used.
      await getEABBinding().RevokeCredential(Number(cred.id ?? 0), 0);
      await load();
    });
  };

  const remove = (cred: EABCredential) => {
    if (!window.confirm(`Delete EAB credential ${cred.key_id}? This cannot be undone.`)) return;
    return run(async () => {
      await getEABBinding().DeleteCredential(Number(cred.id ?? 0));
      await load();
    });
  };

  // done clears the shown-once HMAC key from the view.
  const done = () => {
    created = null;
  };

  onMount(() => {
    run(async () => {
      const caps = (await getEABBinding().Capabilities()) ?? [];
      capabilities = Object.fromEntries(caps.map((c) => [c.op, c]));
      if (can(LIST_OP)) await load();
    });
  });
</script>

<section class="eab">
  <div class="header">
    <h2>EAB Credentials</h2>
    <div class="filters">
      <label>Tenant <input bind:value={tenant} /></label>
      <label><input type="checkbox" bind:checked={activeOnly} />Active only</label>
      <button class="primary" onclick={refresh} disabled={!can(LIST_OP)} title={why(LIST_OP)}>Refresh</button>
      <button onclick={cleanupExpired} disabled={!can(CLEANUP_OP)} title={why(CLEANUP_OP)}>Clean up expired</button>
    </div>
  </div>

  {#if capabilities && !can(LIST_OP)}
    <div class="notice" data-testid="eab-list-withheld">{why(LIST_OP)}</div>
  {/if}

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
            <button aria-label={`QR code for credential ${id}`} disabled={!can(QRCODE_OP)} title={why(QRCODE_OP)} onclick={() => qrCode(id)}>QR</button>
            <button aria-label={`Enrollment URL for credential ${id}`} disabled={!can(URL_OP)} title={why(URL_OP)} onclick={() => enrollmentURL(id)}>URL</button>
            <button aria-label={`Mark credential ${id} used`} disabled={!can(USED_OP)} title={why(USED_OP)} onclick={() => markUsed(cred)}>Used</button>
            <button aria-label={`Revoke credential ${id}`} disabled={!can(REVOKE_OP)} title={why(REVOKE_OP)} onclick={() => revoke(cred)}>Revoke</button>
            <button aria-label={`Delete credential ${id}`} disabled={!can(DELETE_OP)} title={why(DELETE_OP)} onclick={() => remove(cred)}>Delete</button>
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
      <button type="submit" class="primary" disabled={!can(CREATE_OP)} title={why(CREATE_OP)}>Create</button>
      {#if created}
        <p>Key ID <code>{created.key_id}</code>, HMAC key (shown once) <code>{created.hmac_key}</code></p>
        <button type="button" onclick={done}>Done</button>
      {/if}
    </form>

    <form onsubmit={(e) => e.preventDefault()}>
      <h3>Look up</h3>
      <label>Credential ID <input type="number" min="1" bind:value={lookupID} /></label>
      <button type="button" onclick={getByID} disabled={!can(GET_OP)} title={why(GET_OP)}>Get by ID</button>
      <label>Key ID <input bind:value={lookupKeyID} /></label>
      <button type="button" onclick={getByKeyID} disabled={!can(KEY_OP)} title={why(KEY_OP)}>Get by key ID</button>
      {#if found}
        <p><code>{found.key_id}</code> {statusName(found.status)}, expires {when(found.expires_at)}</p>
      {/if}
    </form>

    <form onsubmit={(e) => { e.preventDefault(); validate(); }}>
      <h3>Validate</h3>
      <label>Validate key ID <input bind:value={validateKeyID} /></label>
      <label>HMAC key <input type="password" bind:value={validateHMAC} /></label>
      <button type="submit" disabled={!can(VALIDATE_OP)} title={why(VALIDATE_OP)}>Validate</button>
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
