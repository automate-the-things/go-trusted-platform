/**
 * Unit check of the real-server dashboard port, without a browser or a server:
 *
 *   node web/e2e/real-server/dashboard-port.check.ts
 *
 * (Node strips the types.) The Member Access cases of the mocked
 * web/e2e/dashboard.spec.ts run in dashboard-port.spec.ts on a real tenant
 * member (memberPage, ruling 1849), and the port mocks no route.
 * Exits non-zero on the first failure.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const port = fs.readFileSync(path.join(import.meta.dirname, 'dashboard-port.spec.ts'), 'utf8');
const harness = fs.readFileSync(path.join(import.meta.dirname, 'dashboard.spec.ts'), 'utf8');

assert.ok(port.includes("from './fixtures'"), "dashboard-port.spec.ts imports the harness from './fixtures'");

for (const banned of [
  'page.route(',
  'context.route(',
  'route.fulfill(',
  'api-mock',
  'dashboard-api-mocks',
  'device-api-mock',
  'auth-setup',
  'test.skip(',
]) {
  assert.ok(!port.includes(banned), `dashboard-port.spec.ts does not use ${banned}`);
}

// Ruling 1849: the Member Access cases run on a real tenant member
// (memberPage, which needs freshOwner).
for (const name of ['should load dashboard for tenant members', 'should display navigation for members']) {
  assert.ok(
    port.includes(`test('${name}', async ({ memberPage })`),
    `dashboard-port.spec.ts runs "${name}" on memberPage`,
  );
}
assert.ok(port.includes("test.describe('Member Access'"), 'dashboard-port.spec.ts has the Member Access describe');
assert.ok(port.includes('test.use({ freshOwner: true })'), 'dashboard-port.spec.ts sets freshOwner for memberPage');

// The harness spec no longer lists Member Access as not ported.
assert.ok(
  !harness.includes('Member Access: the harness seeds an admin only'),
  'dashboard.spec.ts no longer lists Member Access as not ported',
);

console.log('dashboard-port.check: ok');
