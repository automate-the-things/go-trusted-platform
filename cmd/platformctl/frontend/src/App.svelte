<script lang="ts">
  import { connection } from './stores/connection.svelte';
  import { nav } from './stores/nav.svelte';
  import ConnectionWizard from './views/ConnectionWizard.svelte';
  import Dashboard from './views/Dashboard.svelte';
  import Identity from './views/Identity.svelte';
</script>

{#if connection.status !== 'connected'}
  <ConnectionWizard />
{:else if nav.active === 'Identity'}
  <Identity />
{:else}
  <Dashboard />
{/if}
