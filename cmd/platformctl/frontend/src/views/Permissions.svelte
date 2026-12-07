<script lang="ts">
  import { getIAMBinding } from '../lib/wails';

  interface Decision {
    allowed: boolean;
    matchedPolicy?: string;
    matchedRule?: string;
    reason?: string;
  }

  let tenantId = $state('');
  let subjectId = $state('');
  let action = $state('');
  let resource = $state('');
  let busy = $state(false);
  let error = $state<string | null>(null);
  let decision = $state<Decision | null>(null);

  let ready = $derived(!!subjectId.trim() && !!action.trim() && !!resource.trim());

  function message(err: unknown): string {
    return err instanceof Error ? err.message : String(err);
  }

  async function check(event: SubmitEvent) {
    event.preventDefault();
    if (!ready || busy) return;
    busy = true;
    error = null;
    decision = null;
    try {
      const resp = await getIAMBinding().CheckPermission(
        tenantId.trim(),
        subjectId.trim(),
        action.trim(),
        resource.trim(),
      );
      // protojson omits a false bool, so a deny has no `allowed` key.
      decision = {
        allowed: resp?.allowed === true,
        matchedPolicy: resp?.matchedPolicy as string | undefined,
        matchedRule: resp?.matchedRule as string | undefined,
        reason: resp?.reason as string | undefined,
      };
    } catch (err) {
      error = message(err);
    } finally {
      busy = false;
    }
  }
</script>

<section class="permissions">
  <div class="header">
    <h2>Check permission</h2>
  </div>

  <form class="check" onsubmit={check}>
    <label>
      Tenant ID
      <input bind:value={tenantId} placeholder="optional" />
    </label>
    <label>
      Subject ID
      <input bind:value={subjectId} />
    </label>
    <label>
      Action
      <input bind:value={action} placeholder="read" />
    </label>
    <label>
      Resource
      <input bind:value={resource} placeholder="devices/d-1" />
    </label>
    <button type="submit" disabled={busy || !ready}>Check</button>
  </form>

  {#if error}
    <div class="error-banner">{error}</div>
  {/if}

  {#if decision}
    <section class="decision" aria-label="Permission decision">
      <dl>
        <dt>Decision</dt>
        <dd class:allowed={decision.allowed} class:denied={!decision.allowed}>
          {decision.allowed ? 'Allowed' : 'Denied'}
        </dd>
        {#if decision.matchedPolicy}
          <dt>Policy</dt>
          <dd>{decision.matchedPolicy}</dd>
        {/if}
        {#if decision.matchedRule}
          <dt>Rule</dt>
          <dd>{decision.matchedRule}</dd>
        {/if}
        {#if decision.reason}
          <dt>Reason</dt>
          <dd>{decision.reason}</dd>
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

  .check {
    display: flex;
    gap: 12px;
    align-items: flex-end;
    margin-bottom: 16px;
  }

  .check label {
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: 13px;
    color: var(--text-secondary);
  }

  .decision {
    padding: 12px 16px;
    border: 1px solid var(--border);
    border-radius: 8px;
  }

  .decision dl {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: 4px 12px;
    margin: 0;
    font-size: 13px;
  }

  .decision dt {
    color: var(--text-secondary);
  }

  .allowed { color: var(--success); font-weight: 600; }
  .denied { color: var(--error); font-weight: 600; }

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
