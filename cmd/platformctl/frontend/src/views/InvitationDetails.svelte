<script lang="ts">
  // InvitationService.GetInvitation: look a tenant invitation up by its id
  // through the InvitationBinding (REST GET /api/v1/invitations/{id}).
  import { getInvitationBinding } from '../lib/wails';

  interface Invitation {
    id?: string;
    tenantId?: string;
    email?: string;
    role?: string;
    status?: string;
    expiresAt?: string;
    acceptedAt?: string;
  }

  const statusLabels: Record<string, string> = {
    INVITATION_STATUS_PENDING: 'Pending',
    INVITATION_STATUS_ACCEPTED: 'Accepted',
    INVITATION_STATUS_EXPIRED: 'Expired',
    INVITATION_STATUS_REVOKED: 'Revoked',
  };

  let idInput = $state('');
  let tokenInput = $state('');
  let loading = $state(false);
  let errorMsg = $state<string | null>(null);
  let invitation = $state<Invitation | null>(null);
  // The token the shown invitation was read by; only a token lookup can be
  // accepted, since AcceptInvitation names the invitation by its token.
  let shownToken = $state<string | null>(null);
  let userIdInput = $state('');

  async function lookUp() {
    errorMsg = null;
    invitation = null;
    shownToken = null;
    const trimmed = idInput.trim();
    if (!/^[0-9]+$/.test(trimmed) || Number(trimmed) === 0) {
      errorMsg = 'Enter a positive invitation ID';
      return;
    }
    await show(() => getInvitationBinding().GetInvitation(Number(trimmed)));
  }

  // InvitationService.GetInvitationByToken: the invitee's secure token
  // (REST GET /api/v1/invitations/token/{token}).
  async function lookUpByToken() {
    errorMsg = null;
    invitation = null;
    const trimmed = tokenInput.trim();
    if (trimmed === '') {
      errorMsg = 'Enter an invitation token';
      return;
    }
    shownToken = null;
    await show(() => getInvitationBinding().GetInvitationByToken(trimmed));
    if (invitation) shownToken = trimmed;
  }

  // InvitationService.AcceptInvitation: the user with the given id takes the
  // pending invitation (REST POST /api/v1/invitations/accept). A refusal
  // leaves the shown invitation in place.
  async function accept() {
    if (!shownToken) return;
    errorMsg = null;
    const trimmed = userIdInput.trim();
    if (!/^[0-9]+$/.test(trimmed) || Number(trimmed) === 0) {
      errorMsg = 'Enter a positive user ID';
      return;
    }
    const token = shownToken;
    loading = true;
    try {
      const resp = await getInvitationBinding().AcceptInvitation(token, Number(trimmed));
      const accepted = (resp?.invitation ?? null) as Invitation | null;
      if (accepted) invitation = accepted;
      else errorMsg = 'The server returned no invitation';
    } catch (e) {
      errorMsg = e instanceof Error ? e.message : String(e);
    } finally {
      loading = false;
    }
  }

  async function show(read: () => Promise<Record<string, unknown>>) {
    loading = true;
    try {
      const resp = await read();
      invitation = (resp?.invitation ?? null) as Invitation | null;
      if (!invitation) errorMsg = 'The server returned no invitation';
    } catch (e) {
      errorMsg = e instanceof Error ? e.message : String(e);
    } finally {
      loading = false;
    }
  }
</script>

<section class="invitation-details">
  <h2>Invitation Details</h2>

  <div class="lookup">
    <label>
      <span>Invitation ID</span>
      <input
        type="text"
        inputmode="numeric"
        bind:value={idInput}
        placeholder="e.g. 42"
        onkeydown={(e) => {
          if (e.key === 'Enter') lookUp();
        }}
      />
    </label>
    <button class="primary" type="button" onclick={lookUp} disabled={loading}>Look up</button>
  </div>

  <div class="lookup">
    <label>
      <span>Invitation token</span>
      <input
        type="text"
        bind:value={tokenInput}
        placeholder="token from the invite link"
        onkeydown={(e) => {
          if (e.key === 'Enter') lookUpByToken();
        }}
      />
    </label>
    <button class="primary" type="button" onclick={lookUpByToken} disabled={loading}>Look up by token</button>
  </div>

  {#if errorMsg}
    <div class="error" role="alert">{errorMsg}</div>
  {/if}

  {#if invitation}
    <dl class="card">
      <dt>ID</dt>
      <dd>{invitation.id ?? '-'}</dd>
      <dt>Email</dt>
      <dd>{invitation.email ?? '-'}</dd>
      <dt>Role</dt>
      <dd>{invitation.role ?? '-'}</dd>
      <dt>Tenant</dt>
      <dd>{invitation.tenantId ?? '-'}</dd>
      <dt>Status</dt>
      <dd>{statusLabels[invitation.status ?? ''] ?? invitation.status ?? 'Unknown'}</dd>
      <dt>Expires</dt>
      <dd>{invitation.expiresAt ?? '-'}</dd>
      {#if invitation.acceptedAt}
        <dt>Accepted</dt>
        <dd>{invitation.acceptedAt}</dd>
      {/if}
    </dl>

    {#if shownToken && invitation.status === 'INVITATION_STATUS_PENDING'}
      <div class="lookup">
        <label>
          <span>Accepting user ID</span>
          <input type="text" inputmode="numeric" bind:value={userIdInput} placeholder="e.g. 42" />
        </label>
        <button class="primary" type="button" onclick={accept} disabled={loading}>Accept invitation</button>
      </div>
    {/if}
  {/if}
</section>

<style>
  .invitation-details {
    display: flex;
    flex-direction: column;
    gap: 16px;
  }

  .lookup {
    display: flex;
    align-items: flex-end;
    gap: 12px;
  }

  label {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  label span {
    font-size: 13px;
    font-weight: 500;
    color: var(--text-secondary);
  }

  .card {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: 8px 16px;
    background: var(--bg-secondary);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 16px;
  }

  dt {
    color: var(--text-secondary);
  }

  .error {
    background: rgba(239, 68, 68, 0.1);
    border: 1px solid var(--error);
    border-radius: 6px;
    padding: 8px 12px;
    color: var(--error);
    font-size: 13px;
  }
</style>
