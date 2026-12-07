import { test, expect, sessionClaims } from './fixtures';
import { SoftAuthenticator } from './fixtures/soft-authenticator';
import { runAttestation } from './global-setup';

/**
 * Authentication cases from the mocked auth.spec.ts that the harness's
 * auth.spec.ts (#2034) does not cover (#2035). The form cases need no
 * server; the protected-route case signs in as the seeded admin through the
 * real WebAuthn login (`adminPage`).
 */

test.describe('Authentication form, extra cases', () => {
  test('does not require a username to log in', async ({ page }) => {
    await page.goto('/auth/webauthn?status=registered');
    await page.click('button:has-text("Log In")');
    await expect(page.getByText(/please enter your username/i)).not.toBeVisible();
  });

  test('keeps the form usable after a validation error', async ({ page }) => {
    await page.goto('/auth/webauthn?status=not_registered');
    await page.click('button:has-text("Register")');
    await expect(page.getByText(/please enter your email address/i)).toBeVisible();

    await page.fill('input[placeholder="Enter your email"]', 't');
    await expect(page.getByRole('button', { name: /register/i })).toBeEnabled();
  });
});

test.describe('Invitation link on the auth page, extra cases', () => {
  test('shows a generic invitation message without a tenant name', async ({ page }) => {
    await page.goto('/auth/webauthn?invitation=e2e-token');

    await expect(page.locator('h2')).toContainText('Join Workspace');
    await expect(page.getByText(/You've been invited to join a workspace/i)).toBeVisible();

    // Submit the invitation: the real server has no invitation behind this
    // token (an expired one cannot be made through the API, whose shortest
    // expiry is an hour), so registration/begin refuses it (validateInvitation:
    // ErrInvitationNotFound is 404) and the page stays on the form with the
    // refusal shown and no session.
    await page.fill('input[placeholder="Enter your email"]', 'e2e-invited@example.com');
    const [begin] = await Promise.all([
      page.waitForResponse(
        (res) => res.url().includes('/api/v1/webauthn/registration/begin') && res.request().method() === 'POST',
      ),
      page.getByRole('button', { name: /register/i }).click(),
    ]);
    expect(begin.status(), 'registration/begin refuses an unknown invitation token').toBe(404);
    expect(JSON.parse(begin.request().postData() ?? '{}').invitation_token).toBe('e2e-token');
    const refusal = page.locator('p[class*="errorMessage"]');
    await expect(refusal).toBeVisible();
    await expect(refusal).not.toHaveText('');
    await expect(page).toHaveURL(/\/auth\/webauthn/);
    expect((await page.context().cookies()).find((c) => c.name === 'jwt')).toBeUndefined();
  });

  test('allows toggling to login with an invitation', async ({ page }) => {
    await page.goto('/auth/webauthn?invitation=e2e-token&tenant_name=Test%20Team');
    await expect(page.locator('h2')).toContainText('Join Workspace');

    await page.click('text=Already have an account? Log In');
    await expect(page.locator('h2')).toContainText('Login');
  });
});

test.describe('Protected routes, signed in', () => {
  test('lets the signed-in admin reach a protected route', async ({ adminPage }) => {
    await adminPage.goto('/admin/tenant');
    await expect(adminPage).toHaveURL(/\/admin\/tenant/);
    await expect(adminPage.getByRole('heading', { name: /tenant dashboard/i })).toBeVisible();
  });
});

test.describe('Accessibility', () => {
  test('the email input is visible and enabled', async ({ page }) => {
    await page.goto('/auth/webauthn?status=not_registered');
    const input = page.getByPlaceholder('Enter your email');
    await expect(input).toBeVisible();
    await expect(input).toBeEnabled();
  });

  test('supports keyboard navigation', async ({ page }) => {
    await page.goto('/auth/webauthn?status=not_registered');
    const input = page.getByPlaceholder('Enter your email');
    await input.click();
    expect(await input.evaluate((el) => document.activeElement === el)).toBe(true);

    await page.keyboard.type('testuser');
    await expect(input).toHaveValue('testuser');
    await page.keyboard.press('Tab');
    const register = page.getByRole('button', { name: /register/i });
    await expect(register).toBeVisible();
    await expect(register).toBeEnabled();
  });

  test('has visible focus indicators', async ({ page }) => {
    await page.goto('/auth/webauthn?status=not_registered');
    const input = page.getByPlaceholder('Enter your email');
    await input.click();
    await input.focus();
    await expect(input).toBeFocused();
  });
});

test.describe('Invitation registration against the server', () => {
  test('an invitation link shows the join form with its email field and Register button', async ({ page }) => {
    await page.goto('/auth/webauthn?invitation=e2e-token&tenant_name=Acme%20Corp');
    await expect(page.locator('h2')).toContainText('Join Workspace');
    await expect(page.getByText(/You've been invited to join Acme Corp/i)).toBeVisible();
    await expect(page.getByPlaceholder('Enter your email')).toBeVisible();
    await expect(page.getByRole('button', { name: /register/i })).toBeVisible();
  });

  test('registering with an invitation token the server never issued is refused', async ({ page }) => {
    // registration/begin validates the token (validateInvitation) and refuses
    // it: no ceremony, no session, the form stays for a retry.
    await new SoftAuthenticator(runAttestation()).install(page);
    await page.goto('/auth/webauthn?invitation=e2e-never-issued-token');
    await page.getByPlaceholder('Enter your email').fill(`e2e-unissued-${Date.now().toString(36)}@example.com`);
    await page.getByRole('button', { name: /register/i }).click();

    await expect(page.locator('[class*="errorMessage"]').first()).toBeVisible({ timeout: 30_000 });
    await expect(page).toHaveURL(/\/auth\/webauthn/);
    await expect(page.getByPlaceholder('Enter your email')).toBeVisible();
    expect((await page.context().cookies()).find((c) => c.name === 'jwt')).toBeUndefined();
  });

  test.describe('an invited user', () => {
    // The member is invited by the tenant owner: invitation.create checks ownership.
    test.use({ freshOwner: true });

    // memberPage registered through /auth/webauthn?invitation=<token> with its
    // own authenticator and landed on /dashboard; its session is the server's.
    test('registers through the invitation link and joins the inviting tenant', async ({ memberPage, tenant }) => {
      await expect(memberPage).toHaveURL(/\/dashboard/);
      const claims = await sessionClaims(memberPage.context());
      expect(claims.tenant_id, 'the invited user joined the inviting tenant').toBe(tenant.id);
      expect(claims.is_tenant_owner, 'an invited member is not the tenant owner').toBeFalsy();
    });
  });
});
