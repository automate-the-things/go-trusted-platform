import { test, expect } from './fixtures';

// PlatformIAMService.VerifyToken (#2053): the tokens page's Verify Token card
// posts to the real server's POST /api/v1/iam/tokens/verify. A made-up token
// is never valid: a daemon with a verifier answers 200 with an invalid
// verdict, one without answers 503, and the card shows either answer.
const VERIFY_PATH = '/api/v1/iam/tokens/verify';

test.describe('IAM token verification, real server', () => {
  test('verifies a made-up token and shows the server verdict', async ({ adminPage }) => {
    await adminPage.goto('/iam/tokens');
    await expect(adminPage.getByRole('heading', { name: 'API Credentials' })).toBeVisible();

    const button = adminPage.getByRole('button', { name: 'Verify token' });
    await expect(button).toHaveAttribute('data-capability-op', `POST ${VERIFY_PATH}`);
    await adminPage.getByLabel('Token to verify').fill(`e2e-not-a-token-${Date.now()}`);

    const answered = adminPage.waitForResponse(
      (r) => r.request().method() === 'POST' && new URL(r.url()).pathname === VERIFY_PATH,
    );
    await button.click();
    const res = await answered;

    if (res.status() === 503) {
      await expect(adminPage.getByTestId('iam-token-verify-error')).toBeVisible();
      return;
    }
    expect(res.status()).toBe(200);
    const verdict = adminPage.getByTestId('iam-token-verdict');
    await expect(verdict).toContainText('Invalid');
    await expect(verdict).not.toContainText('Valid token');
  });
});
