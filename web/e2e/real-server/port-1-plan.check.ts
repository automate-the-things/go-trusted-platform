/**
 * Unit check of part 1 of the real-server ports (#2035), without a browser or
 * a server:
 *
 *   node web/e2e/real-server/port-1-plan.check.ts
 *
 * (Node strips the types.) A mocked part-1 spec stays until its ports cover
 * every case, the tenant-member ones included, and is then deleted (ruling
 * 1849), and
 * docs/plans/1665-port-1.md lists each of the fifteen port specs as done and
 * every `// gap:` and `// covered:` line of the nine devices/iam/invitations
 * ports for the route audit. All fifteen run on the real-server fixtures
 * with no route mock or mock import, each `// covered:` reference is a test
 * line, and the round-4 page fixes are listed as fixed, not as defects.
 * Exits non-zero on the first failure.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const mocked = [
  'attestation-reports',
  'auth',
  'ca',
  'compute',
  'dashboard',
  'devices',
  'iam',
  'invitations',
  'kms',
  'vpn',
];
for (const name of mocked) {
  assert.ok(
    fs.existsSync(path.join(import.meta.dirname, '..', `${name}.spec.ts`)),
    `web/e2e/${name}.spec.ts (mocked) stays until its port covers the member cases (ruling 1849)`,
  );
}

// Mocked specs whose every case runs on a port: deleted (ruling 1849).
// tpm-ops: real-server/tpm-ops.spec.ts runs every mocked case against the
// TPM simulator, the request bodies the mocked spec pinned included.
const replaced = ['attest-cert-record', 'tpm-ops'];
for (const name of replaced) {
  assert.ok(
    !fs.existsSync(path.join(import.meta.dirname, '..', `${name}.spec.ts`)),
    `web/e2e/${name}.spec.ts (mocked) is deleted: real-server/${name}.spec.ts ports every case`,
  );
}

// Mocked specs trimmed case by case: each case a port now runs is deleted,
// and only the cases no real server can produce stay (an injected 500, a
// spinner, a delayed answer).
const trimmed: Record<string, string[]> = {
  invitations: [
    'should handle API error when fetching invitations',
    'should disable button during submission',
  ],
  devices: [
    // Devices: an injected 500 and a held spinner, a member the admin-gated
    // list refuses (devices-port fixme), and form fields the create contract
    // does not have (#455).
    'should show loading state',
    'should handle fetch devices error',
    'should allow tenant members to view devices',
    'should select device type',
    'should fill TPM information',
    // Device profiles: injected 500s and a held spinner.
    'should handle API errors gracefully',
    'should handle create profile error',
    'should show loading state',
    // IDevID: every case that needs a certificate row; the server serves no
    // IDevID certificate list (device-idevid-port gaps).
    'should issue certificate successfully',
    'should open actions menu',
    'should navigate to certificate details',
    'should download certificate',
    'should renew certificate',
    'should revoke certificate with confirmation',
    'should cancel revoke when dialog is dismissed',
    'should not show renew/revoke for non-active certificates',
    'should handle revoke certificate error',
    'should handle download certificate error',
    'should display certificate subject',
    'should display serial number in monospace font',
    'should display formatted dates',
    'should display multiple certificates',
    // vTPM: injected 500s and a held spinner.
    'should show loading state',
    'should handle fetch vTPM error',
    'should handle create vTPM error',
  ],
  iam: [
    // Users, roles, groups, permissions: injected 500s, a held spinner, an
    // empty tenant the signed-in admin always belongs to, and group members
    // and memberships no page shows (iam-users-port, iam-access-port gaps).
    'should show empty state when no users',
    'should show loading state',
    'should show group memberships',
    'should add member to group',
    'should remove member from group',
    'should show empty state when no permissions',
    'should handle fetch users error',
    'should handle fetch roles error',
    'should handle fetch groups error',
    // API credentials: the register ClientSecret the server drops
    // (iam-tokens-port fixmes), injected 500s and a held spinner.
    'should register a new application and show secret',
    'should rotate application secret',
    'should handle API errors gracefully',
    'should handle register application error',
    'should display grant types badges',
    'should show loading state',
    'should copy secret to clipboard',
    // Applications: an injected 500 and a held spinner.
    'should handle API errors gracefully',
    'should show loading state',
  ],
  dashboard: [
    // An unhealthy daemon the API cannot make, an aborted request, a held
    // spinner (twice) and an injected 500 (real-server/dashboard.spec.ts
    // "Not ported"); every other case runs in real-server/dashboard.spec.ts
    // or dashboard-port.spec.ts.
    'should show degraded health status when unhealthy',
    'should handle network failure gracefully',
    'should show loading state while fetching data',
    'should display API error responses gracefully',
    'should show loading state while fetching data',
  ],
  'attestation-reports': [
    // A collected report in each verdict, clock and baseline state, and the
    // new age after a refresh: the harness has no collector to produce one
    // (docs/plans/1665-port-1.md gaps; pinned by device-report-card.test.tsx
    // and device-table-attestation.test.tsx). The heartbeat address needs a
    // heartbeat over mTLS. Never collected (404) and not configured (503), on
    // the card and the fleet row, run in real-server/attestation-reports.spec.ts.
    'state 1: a fresh pass shows the verdict beside its age, every check, and the baseline source',
    'state 2: a stale pass is still shown, visibly stale, with its age',
    'state 3: a cryptographic failure names the failed check and that it failed rather than could not run',
    'a check that could not run is denied but rendered as "Not verified", not "Failed"',
    'the device clock state renders in three states, never two (#509)',
    'a TOFU pass does not render like a signed pass',
    '"Refresh attestation" enqueues (202) and the page re-reads the report and shows the new age',
    'the device detail page shows where the last heartbeat came from',
    'every row shows its verdict beside its age; never collected is neither green nor red',
    'a node whose clock is unsynced is flagged in the fleet table (#509)',
    '"Refresh attestation" from the row menu enqueues and re-reads the fleet',
  ],
  auth: [
    // An injected 500 and a held registration/begin answer. "Account not
    // found" is text no page renders and a usernameless login never asks the
    // server for an account (route audit); a failed login on the server runs
    // in real-server/auth.spec.ts. Every other case runs in
    // real-server/auth.spec.ts or auth-port.spec.ts.
    'should handle login failure for non-existent user',
    'should display error message clearly',
    'should show loading state during authentication',
  ],
  ca: [
    // An expired certificate's badge and an empty CA the harness cannot
    // make, injected issue/revoke failures and an aborted request.
    'should display certificate status badges correctly',
    'should show empty state when no certificates',
    'should handle issue certificate error',
    'should handle revocation error',
    'should handle network timeout gracefully',
    // A pending CSR queue: the server takes no CSR the SDK can seed.
    'should display pending requests',
    'should show request status badges',
    'should show approve and deny actions for pending requests',
    'should display approve button in CSR dialog',
    'should display deny button in CSR dialog',
    // The CRL and bundle placeholders the pages no longer render: no server
    // behaviour behind them (route audit); ca-port.spec.ts runs the pages
    // that now read the server. Every other case, the tenant-member ones
    // included, runs in real-server/ca-port.spec.ts.
    'should show coming soon message',
    'should show disabled generate CRL button',
    'should show disabled download CRL button',
    'should display Certificate Bundle Management card',
    'should display Coming Soon placeholder',
    'should display Root CA Bundle section',
    'should display Intermediate Bundle section',
    'should display Full Chain section',
    'should display three disabled download buttons',
    'should have Root CA Bundle download button disabled',
    'should have Intermediate Bundle download button disabled',
    'should have Full Chain download button disabled',
    'should display bundle sections in a grid layout',
    'should display bundle sections with descriptions',
    'should allow tenant owners to view CA Bundle page',
  ],
  compute: [
    // Injected 503s and prose the harness cannot answer on demand, a held
    // spinner and injected 500s. The skipped clone, VM details and images
    // placeholders stay as gaps for the route audit. Every other case, the
    // tenant-member one included, runs in real-server/compute-port.spec.ts.
    'should treat a transient 503 as an error, not as compute-absent',
    'should treat a transient 503 as an error, not as compute-absent',
    'should treat the registry prose under a non-503 status as an error',
    'should treat a 503 with the registry prose but no discriminator as an error',
    'should show loading state',
    'should handle fetch VMs error',
    'should handle VM operation error',
    'should handle container operation error',
  ],
  kms: [
    // A held spinner and injected fetch, details, generate, rotate and delete
    // failures the harness cannot answer on demand. The skipped encryption
    // placeholders have no page behind them (gaps for the route audit).
    // Every other case, the tenant-member one included, runs in
    // real-server/kms-port.spec.ts.
    'should show loading state',
    'should handle fetch keys error',
    'should handle fetch key details error',
    'should handle generate key error',
    'should handle rotate key error',
    'should handle delete key error',
    'should navigate to encrypt page',
    'should encrypt data with selected key',
    'should decrypt data with selected key',
    'should validate encryption form',
    'should validate decryption form',
    'should copy encrypted result to clipboard',
    'should handle encrypt error',
    'should handle decrypt error',
  ],
  networking: [
    // Held spinners and injected 500s the harness cannot answer on demand.
    'should show loading state for VLANs',
    'should show loading state for gateway',
    'should handle VLANs fetch error',
    'should handle gateway fetch error',
    'should handle DNS zones fetch error',
    'should handle overlay fetch error gracefully',
    'should handle PXE fetch error gracefully',
    // Injected 503 prose: a stopped gatewayd or PXE service, and the
    // SERVICE_NOT_CONFIGURED discriminator under the wrong status.
    'should surface a stopped local gateway as an error, not as gatewayd-absent',
    'should treat a 503 without the discriminator as a PXE error',
    'should treat the discriminator under a non-503 status as a PXE error',
    // A reporting gateway and PXE-booted devices: the harness runs no
    // gateway that reports and boots no machine over PXE (gaps for the
    // route audit). Every other case, the tenant-member one included, runs
    // in real-server/networking-port.spec.ts.
    'should show fleet-only view when this node does not run gatewayd',
    'should show gateway-role state when PXE is not configured on this node',
    'should display PXE devices',
    'should display device provisioning state',
  ],
  vpn: [
    // A reporting gateway with leases, refusals, rejected peers and posture
    // policy errors: the harness runs no gateway that reports (a gap for the
    // route audit). Every other case runs in real-server/vpn.spec.ts.
    'shows the status card',
  ],
};
for (const [name, kept] of Object.entries(trimmed)) {
  const spec = fs.readFileSync(path.join(import.meta.dirname, '..', `${name}.spec.ts`), 'utf8');
  const titles = [...spec.matchAll(/^\s*test\(\s*'([^']+)'/gm)].map((m) => m[1]);
  assert.deepEqual(
    titles.sort(),
    [...kept].sort(),
    `web/e2e/${name}.spec.ts (mocked) keeps only the cases no port runs`,
  );
}

const plan = fs.readFileSync(
  path.join(import.meta.dirname, '..', '..', '..', 'docs', 'plans', '1665-port-1.md'),
  'utf8',
);

const ports = [
  'devices-port',
  'device-profiles-port',
  'device-idevid-port',
  'device-vtpm-port',
  'iam-users-port',
  'iam-access-port',
  'iam-tokens-port',
  'iam-apps-port',
  'invitations-port',
];
for (const name of ports) {
  const spec = fs.readFileSync(path.join(import.meta.dirname, `${name}.spec.ts`), 'utf8');
  assert.ok(plan.includes(`${name}.spec.ts`), `plan lists ${name}.spec.ts as done`);
  for (const m of spec.matchAll(/^\s*\/\/ (gap|covered): (.+?): /gm)) {
    assert.ok(plan.includes(m[2]), `plan lists the ${m[1]} of ${name}.spec.ts: ${m[2]}`);
  }
}

const allPorts = [
  'attest-cert-record',
  'attestation-reports',
  'auth-port',
  'ca-port',
  'compute-port',
  'dashboard-port',
  ...ports,
];
for (const name of allPorts) {
  const file = `${name}.spec.ts`;
  const spec = fs.readFileSync(path.join(import.meta.dirname, file), 'utf8');
  assert.match(
    spec,
    /import\s*\{[^}]*\btest\b[^}]*\}\s*from\s*'\.\/fixtures'/,
    `${file} runs on the real-server fixtures`,
  );
  assert.ok(!spec.includes('page.route'), `${file} names no page.route`);
  assert.ok(!spec.includes('route.fulfill'), `${file} names no route.fulfill`);
  assert.ok(!/from\s*'\.\.\/fixtures\//.test(spec), `${file} imports no mocked-spec fixture`);
  assert.ok(
    !/api-mock|dashboard-api-mocks|device-api-mock/.test(spec),
    `${file} imports no API mock helper`,
  );
  assert.ok(plan.includes(file), `plan names ${file}`);
  for (const m of spec.matchAll(
    /^\s*\/\/ covered: .+?: web\/e2e\/real-server\/([\w.-]+\.spec\.ts):(\d+)\s*$/gm,
  )) {
    const target = fs.readFileSync(path.join(import.meta.dirname, m[1]), 'utf8').split('\n');
    assert.match(
      target[Number(m[2]) - 1] ?? '',
      /^\s*test(\.describe)?\(/,
      `covered reference ${m[1]}:${m[2]} is a test line`,
    );
  }
}

// Ports written after the plan (kms, networking, tpm-ops, vpn): the same
// no-mock rules, without the plan listing (no doc page is written for them).
for (const name of ['kms-port', 'networking-port', 'tpm-ops', 'vpn']) {
  const file = `${name}.spec.ts`;
  const spec = fs.readFileSync(path.join(import.meta.dirname, file), 'utf8');
  assert.match(
    spec,
    /import\s*\{[^}]*\btest\b[^}]*\}\s*from\s*'\.\/fixtures'/,
    `${file} runs on the real-server fixtures`,
  );
  assert.ok(!spec.includes('page.route'), `${file} names no page.route`);
  assert.ok(!spec.includes('route.fulfill'), `${file} names no route.fulfill`);
  assert.ok(!/from\s*'\.\.\/fixtures\//.test(spec), `${file} imports no mocked-spec fixture`);
  assert.ok(
    !/api-mock|dashboard-api-mocks|device-api-mock/.test(spec),
    `${file} imports no API mock helper`,
  );
}

// Slice 7 (ruling 1849): a case a port runs on memberPage is no longer a
// gap in the plan, which must not say the harness has no tenant member.
for (const name of [...allPorts, 'kms-port', 'networking-port']) {
  const spec = fs.readFileSync(path.join(import.meta.dirname, `${name}.spec.ts`), 'utf8');
  for (const m of spec.matchAll(/^\s*test\('([^']+)', async \(\{[^}]*\bmemberPage\b[^}]*\}\)/gm)) {
    const at = plan.indexOf(`- ${m[1]}:`);
    if (at < 0) continue;
    const rest = plan.slice(at + 2);
    const end = rest.search(/\n\s*- /);
    const entry = end < 0 ? rest : rest.slice(0, end);
    assert.ok(
      !/tenant-member\s+session|member\s+account/.test(entry),
      `plan does not list ${name}.spec.ts "${m[1]}" as a tenant-member gap: it runs on memberPage`,
    );
  }
}
for (const stale of ['needs a second, member account', "falls under the harness's member-access gap"]) {
  assert.ok(!plan.includes(stale), `plan no longer says: ${stale}`);
}

const defectsAt = plan.indexOf('- Likely page defects found while porting');
assert.ok(defectsAt >= 0, 'plan has the "Likely page defects" section');
const defects = plan.slice(defectsAt);
for (const fixed of [
  'web/src/app/admin/invitations/page.tsx',
  'web/src/app/(dashboard)/iam/tokens/page.tsx',
]) {
  assert.ok(!defects.includes(fixed), `plan no longer lists ${fixed} as a page defect`);
}
assert.ok(
  defects.includes('web/src/app/(dashboard)/devices/idevid/page.tsx'),
  'plan still lists the IDevID page defect',
);
const fixedAt = plan.indexOf('Fixed on this branch');
assert.ok(fixedAt >= 0, 'plan has a "Fixed on this branch" list');
for (const sha of ['ef7863f4a', '22a9f62f8']) {
  assert.ok(plan.slice(fixedAt).includes(sha), `plan's fixed list names ${sha}`);
}

console.log('port-1-plan.check: ok');
