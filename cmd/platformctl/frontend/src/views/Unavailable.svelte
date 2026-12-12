<script lang="ts">
  let { name }: { name: string } = $props();
</script>

<div class="header">
  <h2>{name}</h2>
</div>
<div class="unavailable">{name} is not available in this version.</div>

<style>
  .header {
    margin-bottom: 24px;
  }

  .unavailable {
    padding: 16px;
    text-align: center;
    color: var(--text-secondary);
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 8px;
  }
</style>
