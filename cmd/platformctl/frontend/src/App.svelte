<script lang="ts">
  import type { Component } from 'svelte';
  import { connection } from './stores/connection.svelte';
  import Sidebar from './components/Sidebar.svelte';
  import StatusBar from './components/StatusBar.svelte';
  import ConnectionWizard from './views/ConnectionWizard.svelte';
  import Dashboard from './views/Dashboard.svelte';
  import EABCredentials from './views/EABCredentials.svelte';

  // The sidebar entries. An entry with no view shows a placeholder until
  // its view lands; a new view adds its component here.
  const views: { id: string; label: string; icon: string; view?: Component }[] = [
    { id: 'dashboard', label: 'Dashboard', icon: '⊞', view: Dashboard },
    { id: 'eab', label: 'EAB Credentials', icon: '🎫', view: EABCredentials },
    { id: 'ca', label: 'CA', icon: '🔐' },
    { id: 'devices', label: 'Devices', icon: '💻' },
    { id: 'tpm', label: 'TPM', icon: '🔑' },
    { id: 'iam', label: 'IAM', icon: '👤' },
    { id: 'kms', label: 'KMS', icon: '🗝' },
    { id: 'sdn', label: 'SDN', icon: '🌐' },
    { id: 'compute', label: 'Compute', icon: '⚡' },
  ];

  let active = $state('dashboard');
  const current = $derived(views.find((v) => v.id === active) ?? views[0]);
</script>

{#if connection.status === 'connected'}
  <div class="layout">
    <Sidebar items={views} {active} onselect={(id) => (active = id)} />
    <main class="content">
      {#if current.view}
        {@const View = current.view}
        <View />
      {:else}
        <p class="placeholder">{current.label} has no platformctl view yet.</p>
      {/if}
    </main>
    <StatusBar />
  </div>
{:else}
  <ConnectionWizard />
{/if}

<style>
  .layout {
    display: flex;
    flex: 1;
    overflow: hidden;
  }

  .content {
    flex: 1;
    padding: 24px;
    overflow-y: auto;
  }

  .placeholder {
    padding: 16px;
    text-align: center;
    color: var(--text-secondary);
  }
</style>
