import type { PlatformClient } from 'trusted-platform-sdk';
import { expect, test } from './fixtures';

/**
 * Invitation reads against the real platformd (#2056, epic #1665 slice 19).
 *
 * GetInvitation: the tenant Invitations row menu's View Details reads
 * GET /api/v1/invitations/{id} through the SDK and shows the served record.
 * The spec seeds one invitation through the SDK, then follows the daemon's
 * capability answer: an offered read opens the details dialog with the
 * record the daemon returns to the SDK, a withheld one greys the item out
 * with the daemon's reason. No mocked routes.
 */

interface CapabilityEntry {
  op: string;
  enabled: boolean;
  reason?: string;
}

const LIST_OP = 'GET /api/v1/invitations';
const GET_OP = 'GET /api/v1/invitations/{id:[0-9]+}';

async function capability(sdk: PlatformClient, op: string): Promise<CapabilityEntry> {
  const res = await sdk.capabilities.list();
  expect(res.success, `capabilities.list: ${JSON.stringify(res.error)}`).toBeTruthy();
  const found = (res.data?.capabilities ?? []).find((c: CapabilityEntry) => c.op === op);
  expect(found, `the capabilities list has no entry for ${op}`).toBeDefined();
  return found!;
}

test.describe('Invitations against the real platformd', () => {
  test('View Details reads the invitation by id', async ({ adminPage, sdk }) => {
    const list = await capability(sdk, LIST_OP);
    const get = await capability(sdk, GET_OP);

    if (!list.enabled) {
      await adminPage.goto('/tenant/invitations');
      const card = adminPage.getByTestId('invitations-not-enabled');
      await expect(card).toBeVisible();
      await expect(card).toContainText(list.reason ?? '');
      return;
    }

    const email = `e2e-inv-${Date.now().toString(36)}@example.com`;
    const created = await sdk.invitation.create({ email, role: 'user' });
    expect(created.success, `invitation.create: ${JSON.stringify(created.error)}`).toBeTruthy();
    const id = String(created.data?.invitation?.id ?? '');
    expect(id, 'the created invitation carries an id').not.toBe('');

    await adminPage.goto('/tenant/invitations');
    const row = adminPage.getByRole('row').filter({ hasText: email });
    await expect(row).toBeVisible();
    await row.getByRole('button', { name: 'Open menu' }).click();
    const view = adminPage.getByRole('menuitem', { name: 'View Details' });
    await expect(view).toBeVisible();

    if (!get.enabled) {
      await expect(view).toHaveAttribute('aria-disabled', 'true');
      await expect(view).toHaveAttribute('title', get.reason ?? '');
      return;
    }

    const served = await sdk.invitation.get(id);
    expect(served.success, `invitation.get ${id}: ${JSON.stringify(served.error)}`).toBeTruthy();
    const record = served.data!.invitation;

    await view.click();
    const details = adminPage.getByTestId('invitation-details');
    await expect(details).toBeVisible();
    await expect(details).toContainText(record.email);
    await expect(details).toContainText(record.role);
    const status = String(record.status);
    await expect(adminPage.getByTestId('invitation-details-status')).toHaveText(
      status.charAt(0).toUpperCase() + status.slice(1),
    );
  });
});
