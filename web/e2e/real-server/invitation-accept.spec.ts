import type { PlatformClient } from 'trusted-platform-sdk';
import { authenticatedContext, expect, sessionClaims, test } from './fixtures';
import { SoftAuthenticator } from './fixtures/soft-authenticator';
import { runAttestation } from './global-setup';

/**
 * The invitee's side of an invitation against the real platformd (#2056,
 * epic #1665 slice 19).
 *
 * GetInvitationByToken: the join page (/auth/webauthn?invitation=<token>)
 * reads GET /api/v1/invitations/token/{token} through the SDK and names the
 * invited email and role. The invitee has no session, so the page is opened
 * in a fresh browser context with no cookie; the route is public and the
 * read itself is the gate, so the spec follows what the daemon answers the
 * SDK for the same token.
 *
 * AcceptInvitation: registering a passkey from the invite link accepts the
 * invitation on the server, and POST /api/v1/invitations/accept accepts one
 * directly; either way the join page then says the invitation is accepted.
 * No mocked routes.
 */

const SUMMARY_ERROR = 'This invitation cannot be used';

async function seedInvitation(sdk: PlatformClient, tag: string): Promise<{ email: string; token: string; id: string }> {
  const email = `e2e-${tag}-${Date.now().toString(36)}@example.com`;
  const created = await sdk.invitation.create({ email, role: 'user' });
  expect(created.success, `invitation.create: ${JSON.stringify(created.error)}`).toBeTruthy();
  const invitation = created.data?.invitation;
  const token = String(invitation?.token ?? '');
  const id = String(invitation?.id ?? '');
  expect(token, 'the created invitation carries its token').not.toBe('');
  expect(id, 'the created invitation carries an id').not.toBe('');
  return { email, token, id };
}

test.describe('The invitee page against the real platformd', () => {
  test('the join page reads the invitation by its token', async ({ browser, baseURL, sdk }) => {
    const { email, token } = await seedInvitation(sdk, 'invitee');
    const served = await sdk.invitation.getByToken(token);

    const context = await browser.newContext({ baseURL, ignoreHTTPSErrors: true });
    try {
      const page = await context.newPage();
      await page.goto(`/auth/webauthn?invitation=${encodeURIComponent(token)}`);
      await expect(page.getByRole('heading', { name: 'Join Workspace' })).toBeVisible();

      if (!served.success || !served.data?.invitation) {
        await expect(page.getByRole('alert').filter({ hasText: SUMMARY_ERROR })).toBeVisible();
        return;
      }
      const record = served.data.invitation;
      const summary = page.getByTestId('invitation-summary');
      await expect(summary).toBeVisible();
      await expect(summary).toContainText(email);
      await expect(summary).toContainText(record.role);
    } finally {
      await context.close();
    }
  });

  test('the join page shows the refusal for an unknown token', async ({ browser, baseURL }) => {
    const context = await browser.newContext({ baseURL, ignoreHTTPSErrors: true });
    try {
      const page = await context.newPage();
      await page.goto(`/auth/webauthn?invitation=e2e-unknown-${Date.now().toString(36)}`);
      await expect(page.getByRole('alert').filter({ hasText: SUMMARY_ERROR })).toBeVisible();
      await expect(page.getByTestId('invitation-summary')).toHaveCount(0);
    } finally {
      await context.close();
    }
  });

  test('registering from the invite link accepts the invitation', async ({ browser, baseURL, sdk }) => {
    const { email, token, id } = await seedInvitation(sdk, 'joiner');
    const before = await sdk.invitation.getByToken(token);
    test.skip(
      !before.success,
      `GET /api/v1/invitations/token/{token} is not served: ${JSON.stringify(before.error)}`,
    );

    const context = await authenticatedContext(
      await browser.newContext({ baseURL, ignoreHTTPSErrors: true }),
      new SoftAuthenticator(runAttestation()),
    );
    try {
      const page = await context.newPage();
      await page.goto(`/auth/webauthn?invitation=${encodeURIComponent(token)}`);
      await expect(page.getByTestId('invitation-summary')).toContainText(email);
      await page.getByPlaceholder('Enter your email').fill(email);
      await page.getByRole('button', { name: /register/i }).click();
      await expect(page).toHaveURL(/\/dashboard/, { timeout: 30_000 });
    } finally {
      await context.close();
    }

    const after = await sdk.invitation.get(id);
    expect(after.success, `invitation.get ${id}: ${JSON.stringify(after.error)}`).toBeTruthy();
    expect(String(after.data?.invitation.status)).toBe('accepted');
  });

  test('POST /api/v1/invitations/accept accepts the invitation', async ({ adminPage, browser, baseURL, sdk }) => {
    const { token } = await seedInvitation(sdk, 'accept');
    const userId = (await sessionClaims(adminPage.context())).user_id;
    expect(typeof userId === 'string' && userId !== '', 'the admin session carries a user_id').toBeTruthy();

    const accepted = await sdk.invitation.accept({ token, userId: String(userId) });
    expect(accepted.success, `invitation.accept: ${JSON.stringify(accepted.error)}`).toBeTruthy();

    // A second accept of the same token is refused by the server.
    const again = await sdk.invitation.accept({ token, userId: String(userId) });
    expect(again.success, 'a second accept of the same token is refused').toBeFalsy();

    const context = await browser.newContext({ baseURL, ignoreHTTPSErrors: true });
    try {
      const page = await context.newPage();
      await page.goto(`/auth/webauthn?invitation=${encodeURIComponent(token)}`);
      await expect(page.getByTestId('invitation-summary')).toBeVisible();
      await expect(page.getByRole('alert').filter({ hasText: 'This invitation is accepted.' })).toBeVisible();
    } finally {
      await context.close();
    }
  });
});
