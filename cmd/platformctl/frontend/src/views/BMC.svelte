<script lang="ts">
  // BMC view (row #2039): a device profile's baseboard management controller,
  // starting with its power state and the power actions.
  import { getBMCBinding } from '../lib/wails';

  type PowerAction = 'PowerOn' | 'PowerOff' | 'PowerReset' | 'PowerCycle';

  const actions: Array<{ label: string; call: PowerAction }> = [
    { label: 'Power On', call: 'PowerOn' },
    { label: 'Power Off', call: 'PowerOff' },
    { label: 'Reset', call: 'PowerReset' },
    { label: 'Cycle', call: 'PowerCycle' },
  ];

  let profileInput = $state('');
  let profileID = $state<number | null>(null);
  let powerState = $state<string | null>(null);
  let busy = $state(false);
  let error = $state<string | null>(null);

  // shortState turns BMC_POWER_STATE_ON into ON.
  function shortState(value: unknown): string {
    const s = typeof value === 'string' && value !== '' ? value : 'BMC_POWER_STATE_UNSPECIFIED';
    return s.replace(/^BMC_POWER_STATE_/, '');
  }

  function message(e: unknown): string {
    return e instanceof Error ? e.message : String(e);
  }

  async function load() {
    error = null;
    const trimmed = profileInput.trim();
    if (!/^[1-9][0-9]*$/.test(trimmed)) {
      error = 'Profile ID must be a positive integer';
      return;
    }
    const id = Number(trimmed);
    busy = true;
    try {
      const resp = await getBMCBinding().PowerStatus(id);
      profileID = id;
      powerState = shortState(resp?.state);
    } catch (e) {
      profileID = null;
      powerState = null;
      error = message(e);
    } finally {
      busy = false;
    }
  }

  async function run(call: PowerAction) {
    if (profileID === null) return;
    error = null;
    busy = true;
    try {
      const resp = await getBMCBinding()[call](profileID);
      powerState = shortState(resp?.currentState);
    } catch (e) {
      error = message(e);
    } finally {
      busy = false;
    }
  }
</script>

<section class="bmc">
  <h2>BMC</h2>

  <form class="profile" onsubmit={(e) => { e.preventDefault(); load(); }}>
    <label for="bmc-profile-id">Profile ID</label>
    <input id="bmc-profile-id" type="text" inputmode="numeric" bind:value={profileInput} />
    <button type="submit" disabled={busy}>Load</button>
  </form>

  {#if error}
    <p class="error" role="alert">{error}</p>
  {/if}

  <div class="card">
    <h3>Power</h3>
    <p>State: <strong>{powerState ?? '-'}</strong></p>
    <div class="actions">
      {#each actions as action (action.call)}
        <button disabled={busy || profileID === null} onclick={() => run(action.call)}>
          {action.label}
        </button>
      {/each}
    </div>
  </div>
</section>

<style>
  .bmc {
    padding: 1rem;
  }
  .profile {
    display: flex;
    gap: 0.5rem;
    align-items: center;
    margin-bottom: 1rem;
  }
  .card {
    border: 1px solid var(--border, #ccc);
    border-radius: 6px;
    padding: 1rem;
  }
  .actions {
    display: flex;
    gap: 0.5rem;
  }
  .error {
    color: var(--danger, #c00);
  }
</style>
