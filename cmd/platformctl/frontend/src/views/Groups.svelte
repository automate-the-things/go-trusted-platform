<script lang="ts">
  import { getIAMBinding } from '../lib/wails';

  interface Group {
    id: string;
    tenantId?: string;
    name?: string;
    description?: string;
    members: string[];
    membersUnavailable?: string;
  }

  let tenantId = $state('');
  let groupId = $state('');
  let name = $state('');
  let description = $state('');
  let userId = $state('');
  let busy = $state(false);
  let error = $state<string | null>(null);
  let group = $state<Group | null>(null);

  let canCreate = $derived(!!name.trim());
  let canShow = $derived(!!groupId.trim());
  let canChangeMember = $derived(!!groupId.trim() && !!userId.trim());

  function message(err: unknown): string {
    return err instanceof Error ? err.message : String(err);
  }

  function toGroup(resp: Record<string, unknown> | null | undefined): Group | null {
    const g = resp?.group as Record<string, unknown> | undefined;
    if (!g) return null;
    return {
      id: String(g.id ?? ''),
      tenantId: g.tenantId as string | undefined,
      name: g.name as string | undefined,
      description: g.description as string | undefined,
      // protojson omits an empty list, so a group with no members has no key.
      members: Array.isArray(g.members) ? (g.members as string[]) : [],
      membersUnavailable: g.membersUnavailable as string | undefined,
    };
  }

  async function run(call: () => Promise<Record<string, unknown>>) {
    busy = true;
    error = null;
    group = null;
    try {
      group = toGroup(await call());
    } catch (err) {
      error = message(err);
    } finally {
      busy = false;
    }
  }

  async function create(event: SubmitEvent) {
    event.preventDefault();
    if (!canCreate || busy) return;
    await run(() =>
      getIAMBinding().CreateGroup(tenantId.trim(), groupId.trim(), name.trim(), description.trim()),
    );
  }

  async function show() {
    if (!canShow || busy) return;
    await run(() => getIAMBinding().GetGroup(tenantId.trim(), groupId.trim()));
  }

  // An empty name or description leaves that field of the group unchanged.
  async function update() {
    if (!canShow || busy) return;
    await run(() =>
      getIAMBinding().UpdateGroup(tenantId.trim(), groupId.trim(), name.trim(), description.trim()),
    );
  }

  // The member calls return only a status, so the group is read again to
  // show its members after the change.
  async function changeMember(add: boolean) {
    if (!canChangeMember || busy) return;
    const t = tenantId.trim();
    const g = groupId.trim();
    const u = userId.trim();
    await run(async () => {
      const iam = getIAMBinding();
      await (add ? iam.AddGroupMember(t, g, u) : iam.RemoveGroupMember(t, g, u));
      return iam.GetGroup(t, g);
    });
  }
</script>

<section class="groups">
  <div class="header">
    <h2>Groups</h2>
  </div>

  <form class="group-form" onsubmit={create}>
    <label>
      Tenant ID
      <input bind:value={tenantId} placeholder="optional" />
    </label>
    <label>
      Group ID
      <input bind:value={groupId} />
    </label>
    <label>
      Name
      <input bind:value={name} />
    </label>
    <label>
      Description
      <input bind:value={description} placeholder="optional" />
    </label>
    <button type="submit" disabled={busy || !canCreate}>Create group</button>
    <button type="button" disabled={busy || !canShow} onclick={show}>Show group</button>
    <button type="button" disabled={busy || !canShow} onclick={update}>Update group</button>
    <label>
      User ID
      <input bind:value={userId} />
    </label>
    <button type="button" disabled={busy || !canChangeMember} onclick={() => changeMember(true)}>
      Add member
    </button>
    <button type="button" disabled={busy || !canChangeMember} onclick={() => changeMember(false)}>
      Remove member
    </button>
  </form>

  {#if error}
    <div class="error-banner">{error}</div>
  {/if}

  {#if group}
    <section class="group" aria-label="Group">
      <dl>
        <dt>ID</dt>
        <dd>{group.id}</dd>
        {#if group.tenantId}
          <dt>Tenant</dt>
          <dd>{group.tenantId}</dd>
        {/if}
        {#if group.name}
          <dt>Name</dt>
          <dd>{group.name}</dd>
        {/if}
        {#if group.description}
          <dt>Description</dt>
          <dd>{group.description}</dd>
        {/if}
        <dt>Members</dt>
        {#if group.membersUnavailable}
          <dd class="unavailable">{group.membersUnavailable}</dd>
        {:else}
          <dd>{group.members.length ? group.members.join(', ') : 'none'}</dd>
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

  .group-form {
    display: flex;
    gap: 12px;
    align-items: flex-end;
    margin-bottom: 16px;
  }

  .group-form label {
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: 13px;
    color: var(--text-secondary);
  }

  .group {
    padding: 12px 16px;
    border: 1px solid var(--border);
    border-radius: 8px;
  }

  .group dl {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: 4px 12px;
    margin: 0;
    font-size: 13px;
  }

  .group dt {
    color: var(--text-secondary);
  }

  .unavailable {
    color: var(--text-secondary);
    font-style: italic;
  }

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
