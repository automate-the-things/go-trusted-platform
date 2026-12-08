<script lang="ts">
  import { getIAMBinding } from '../lib/wails';

  interface Verification {
    valid: boolean;
    userId?: string;
    tenantId?: string;
    scopes: string[];
    expiresAt?: string;
    reason?: string;
  }

  let token = $state('');
  let busy = $state(false);
  let error = $state<string | null>(null);
  let verification = $state<Verification | null>(null);

  let ready = $derived(!!token.trim());

  function message(err: unknown): string {
    return err instanceof Error ? err.message : String(err);
  }

  // expires_at is int64 Unix seconds; protojson renders it as a string.
  function expiry(raw: unknown): string | undefined {
    const seconds = Number(raw);
    if (!raw || !Number.isFinite(seconds) || seconds <= 0) return undefined;
    return new Date(seconds * 1000).toISOString();
  }

  async function verify(event: SubmitEvent) {
    event.preventDefault();
    if (!ready || busy) return;
    busy = true;
    error = null;
    verification = null;
    try {
      const resp = await getIAMBinding().VerifyToken(token.trim());
      // protojson omits a false bool, so a rejected token has no `valid` key.
      verification = {
        valid: resp?.valid === true,
        userId: resp?.userId as string | undefined,
        tenantId: resp?.tenantId as string | undefined,
        scopes: Array.isArray(resp?.scopes) ? (resp.scopes as string[]) : [],
        expiresAt: expiry(resp?.expiresAt),
        reason: resp?.reason as string | undefined,
      };
    } catch (err) {
      error = message(err);
    } finally {
      busy = false;
    }
  }
</script>

<section class="tokens">
  <div class="header">
    <h2>Verify token</h2>
  </div>

  <form class="verify" onsubmit={verify}>
    <label>
      Token
      <input bind:value={token} type="password" autocomplete="off" />
    </label>
    <button type="submit" disabled={busy || !ready}>Verify</button>
  </form>

  {#if error}
    <div class="error-banner">{error}</div>
  {/if}

  {#if verification}
    <section class="result" aria-label="Token verification">
      <dl>
        <dt>Status</dt>
        <dd class:valid={verification.valid} class:invalid={!verification.valid}>
          {verification.valid ? 'Valid' : 'Invalid'}
        </dd>
        {#if verification.userId}
          <dt>User</dt>
          <dd>{verification.userId}</dd>
        {/if}
        {#if verification.tenantId}
          <dt>Tenant</dt>
          <dd>{verification.tenantId}</dd>
        {/if}
        {#if verification.scopes.length > 0}
          <dt>Scopes</dt>
          <dd>{verification.scopes.join(', ')}</dd>
        {/if}
        {#if verification.expiresAt}
          <dt>Expires</dt>
          <dd>{verification.expiresAt}</dd>
        {/if}
        {#if verification.reason}
          <dt>Reason</dt>
          <dd>{verification.reason}</dd>
        {/if}
      </dl>
    </section>
  {/if}
</section>

<style>
  .header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin: 24px 0 16px;
  }

  .verify {
    display: flex;
    gap: 12px;
    align-items: flex-end;
    margin-bottom: 16px;
  }

  .verify label {
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: 13px;
    color: var(--text-secondary);
  }

  .result {
    padding: 12px 16px;
    border: 1px solid var(--border);
    border-radius: 8px;
  }

  .result dl {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: 4px 12px;
    margin: 0;
    font-size: 13px;
  }

  .result dt {
    color: var(--text-secondary);
  }

  .valid { color: var(--success); font-weight: 600; }
  .invalid { color: var(--error); font-weight: 600; }

  .error-banner {
    padding: 16px;
    text-align: center;
    background: rgba(239, 68, 68, 0.1);
    border: 1px solid var(--error);
    border-radius: 8px;
    color: var(--error);
    margin-bottom: 12px;
  }
</style>
