import { createHash } from 'node:crypto';
import type { Page, Request, Response } from '@playwright/test';
import { PlatformClient } from 'trusted-platform-sdk';
import { expect, requestFetch, test } from './fixtures';
import { unwrapPayload } from './fixtures/wire';

/*
 * The KMS Crypto tools page on /kms/encrypt against the real server (#2057,
 * UI epic #1665). Each card's result is compared with what the server
 * answered to its KMS route. No page.route mocks.
 *
 * The real-server fixture runs local KMS on embedded go-quicbaas, so it
 * must offer backend status, hash, random, both data-key operations and key
 * create: the first test asserts that, and every success test requires its
 * operation rather than skipping, so a daemon that stops registering KMS
 * fails this suite. Withheld controls are tested against a server that
 * lacks the service, in (dashboard)/kms/encrypt/page.test.tsx.
 */

const STATUS_OP = 'GET /api/v1/kms/backend/status';
const HASH_OP = 'POST /api/v1/kms/hash';
const RANDOM_OP = 'POST /api/v1/kms/random';
const HMAC_OP = 'POST /api/v1/kms/hmac/{name}';
const VERIFY_OP = 'POST /api/v1/kms/hmac/{name}/verify';
const DATA_KEY_OP = 'POST /api/v1/kms/data-keys';
const WRAPPED_OP = 'POST /api/v1/kms/data-keys/wrapped';
const DECRYPT_OP = 'POST /api/v1/kms/decrypt/{name}';

const STATUS_PATH = '/api/v1/kms/backend/status';
const HASH_PATH = '/api/v1/kms/hash';
const RANDOM_PATH = '/api/v1/kms/random';
const DATA_KEY_PATH = '/api/v1/kms/data-keys';
const WRAPPED_PATH = '/api/v1/kms/data-keys/wrapped';
const NOT_OFFERED = 'not offered by this server';
// The reason the page withholds HMAC compute and verify (go-quicbaas#1782).
const HMAC_WITHHELD = 'HMAC waits on the go-quicbaas pin bump (#2735)';

const CREATE_KEY_OP = 'POST /api/v1/kms/keys';
const KMS_OPS = [STATUS_OP, HASH_OP, RANDOM_OP, HMAC_OP, VERIFY_OP, DATA_KEY_OP, WRAPPED_OP, CREATE_KEY_OP, DECRYPT_OP];

// Name prefixes of the keys a test creates. When the server offers key
// create, each test makes its own key under a unique name, requires the
// operation under test to succeed and deletes the key at the end. When it
// does not, the prefix itself names a key the server does not hold, and the
// page must show the server's refusal.
const HMAC_KEY = 'e2e-crypto-tools-hmac';
const KEK = 'e2e-crypto-tools-kek';
const WRAPPING_KEY = 'e2e-crypto-tools-wrap';

const hmacPath = (name: string): string => `/api/v1/kms/hmac/${name}`;
const verifyPath = (name: string): string => `/api/v1/kms/hmac/${name}/verify`;
const decryptPath = (name: string): string => `/api/v1/kms/decrypt/${encodeURIComponent(name)}`;

type Usage = 'ENCRYPT' | 'DECRYPT' | 'SIGN' | 'VERIFY' | 'WRAP' | 'UNWRAP';
const HMAC_USAGE: Usage[] = ['SIGN', 'VERIFY'];
const WRAP_USAGE: Usage[] = ['ENCRYPT', 'DECRYPT', 'WRAP', 'UNWRAP'];

interface Capability {
  enabled: boolean;
  reason: string;
}

/**
 * The SDK on the system tenant's session. Every /api/v1/kms route refuses a
 * caller outside the system tenant (RequireTenant(system)), so the KMS tests
 * drive the page and the SDK as the system tenant's administrator.
 */
function systemSdk(page: Page, baseURL: string | undefined): PlatformClient {
  if (!baseURL) throw new Error('[real-server] the project sets no baseURL');
  return new PlatformClient({
    baseUrl: new URL('/api', baseURL).href,
    fetch: requestFetch(page.context().request),
    retry: { maxRetries: 0 },
  });
}

/** The KMS operations the configured fixture must offer. */
const FIXTURE_OPS = [STATUS_OP, HASH_OP, RANDOM_OP, DATA_KEY_OP, WRAPPED_OP, CREATE_KEY_OP, DECRYPT_OP];

/** Fails the test unless the server offers op. */
function requireOffered(caps: Record<string, Capability>, op: string): void {
  expect(caps[op].enabled, `the KMS fixture does not offer ${op}: ${caps[op].reason}`).toBe(true);
}

/** The server's answers for every KMS crypto op from its capabilities list. */
async function kmsCapabilities(sdk: PlatformClient): Promise<Record<string, Capability>> {
  const res = await sdk.capabilities.list();
  if (!res.success || !res.data) {
    throw new Error(`capabilities list failed: ${JSON.stringify(res.error)}`);
  }
  const out: Record<string, Capability> = {};
  for (const op of KMS_OPS) {
    const entry = res.data.capabilities.find((c) => c.op === op);
    out[op] = entry ? { enabled: entry.enabled, reason: entry.reason ?? '' } : { enabled: false, reason: NOT_OFFERED };
  }
  return out;
}

function isCall(r: Request, method: string, path: string): boolean {
  return r.method() === method && new URL(r.url()).pathname === path;
}

function answerTo(page: Page, method: string, path: string): Promise<Response> {
  return page.waitForResponse((r) => isCall(r.request(), method, path));
}

/** The error text of a refused answer, from the control plane's error envelope. */
async function refusalText(r: Response): Promise<string> {
  const body = (await r.json().catch(() => ({}))) as { error?: unknown; message?: unknown };
  if (typeof body.error === 'string') return body.error;
  if (body.error && typeof body.error === 'object' && 'message' in body.error) {
    return String((body.error as { message: unknown }).message);
  }
  return typeof body.message === 'string' ? body.message : '';
}

/** A key name no test creates, so the server holds no such key. */
function unknownKey(prefix: string): string {
  return `${prefix}-missing-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
}

/** Creates an AES-256 key under a unique name, requires success and records it in made. */
async function createKey(sdk: PlatformClient, prefix: string, usage: Usage[], made: string[]): Promise<string> {
  const name = `${prefix}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  const res = await sdk.kms.generateKey({ name, keySpec: { algorithm: 'AES_256', usage } });
  if (!res.success) {
    throw new Error(`create key ${name} failed: ${JSON.stringify(res.error)}`);
  }
  made.push(name);
  return name;
}

/**
 * Deletes the keys a test created and fails teardown when any deletion
 * failed (a refusal or a thrown error), naming each key left behind, so a
 * test never passes while it leaks keys into the server.
 */
async function deleteKeys(sdk: PlatformClient, made: string[]): Promise<void> {
  const failed: string[] = [];
  for (const keyId of made) {
    try {
      const res = await sdk.kms.deleteKey({ keyId, force: true });
      if (!res.success) failed.push(`${keyId}: ${JSON.stringify(res.error)}`);
    } catch (err) {
      failed.push(`${keyId}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  if (failed.length > 0) {
    throw new Error(`teardown: ${failed.length} key deletion(s) failed:\n${failed.join('\n')}`);
  }
}

/** The same base64 MAC with its first byte flipped. */
function tamper(b64: string): string {
  const bytes = Buffer.from(b64, 'base64');
  bytes[0] = (bytes[0] ?? 0) ^ 0xff;
  return bytes.toString('base64');
}

function b64Hex(b64: string): string {
  return Buffer.from(b64, 'base64').toString('hex');
}

async function openTools(page: Page): Promise<void> {
  await page.goto('/kms/encrypt');
  await expect(page.getByRole('heading', { name: 'Crypto Tools' })).toBeVisible();
}

/** Withheld: the button is disabled with the server's reason and a click sends nothing. */
async function expectWithheld(page: Page, name: string, cap: Capability, method: string, path: string): Promise<void> {
  const seen: string[] = [];
  page.on('request', (req) => {
    if (isCall(req, method, path)) seen.push(req.url());
  });
  await openTools(page);
  const button = page.getByRole('button', { name, exact: true });
  await expect(button).toHaveAttribute('data-capability-enabled', 'false');
  await expect(button).toBeDisabled();
  if (cap.reason && cap.reason !== NOT_OFFERED) await expect(button).toHaveAttribute('title', cap.reason);
  await button.click({ force: true });
  expect(seen).toEqual([]);
}

/** Clicks an enabled button and returns the server's answer to its route. */
async function press(page: Page, name: string, method: string, path: string): Promise<Response> {
  const button = page.getByRole('button', { name, exact: true });
  await expect(button).toHaveAttribute('data-capability-enabled', 'true');
  const res = answerTo(page, method, path);
  await button.click();
  return res;
}

/** A refused answer shows the page's failure toast with the server's reason. */
async function expectRefusal(page: Page, r: Response, title: string, testId: string): Promise<void> {
  const text = await refusalText(r);
  await expect(page.getByText(title).first()).toBeVisible();
  if (text) await expect(page.getByText(text).first()).toBeVisible();
  await expect(page.getByTestId(testId)).toHaveCount(0);
}

test.describe('KMS Crypto tools (real server)', () => {
  test('redirects to login when not authenticated', async ({ page }) => {
    await page.goto('/kms/encrypt');
    await expect(page).toHaveURL(/\/auth\/webauthn/);
  });

  test('the KMS fixture offers backend status, hash, random, data keys and key create', async ({ systemPage, baseURL }) => {
    const caps = await kmsCapabilities(systemSdk(systemPage, baseURL));
    for (const op of FIXTURE_OPS) requireOffered(caps, op);
  });

  test('Backend status shows the backend type and status the server answers', async ({ systemPage, baseURL }) => {
    const sdk = systemSdk(systemPage, baseURL);
    const caps = await kmsCapabilities(sdk);
    requireOffered(caps, STATUS_OP);
    const res = answerTo(systemPage, 'GET', STATUS_PATH);
    await openTools(systemPage);
    const r = await res;
    expect(r.ok(), `Backend status answered ${r.status()}: ${await refusalText(r)}`).toBe(true);
    const answer = unwrapPayload<{ backend_type?: string; status?: string }>(await r.json());
    expect(answer.backend_type, 'backend status answered no backend_type').toBeTruthy();
    expect(answer.status, 'backend status answered no status').toBeTruthy();
    await expect(systemPage.getByText(answer.backend_type ?? '', { exact: true }).first()).toBeVisible();
    await expect(systemPage.getByText(answer.status ?? '', { exact: true }).first()).toBeVisible();
  });

  test('Hash shows the digest the server answers', async ({ systemPage, baseURL }) => {
    const sdk = systemSdk(systemPage, baseURL);
    const caps = await kmsCapabilities(sdk);
    requireOffered(caps, HASH_OP);
    await openTools(systemPage);
    const message = 'real-server crypto tools';
    // The page hashes with its default SHA256. The expected digest is
    // computed here from the text typed, not taken from the reply: a request
    // that sent other bytes (empty, double-encoded) answers another digest.
    const expected = createHash('sha256').update(message, 'utf8').digest();
    await systemPage.getByLabel('Data to hash', { exact: true }).fill(message);
    const r = await press(systemPage, 'Hash', 'POST', HASH_PATH);
    expect(r.ok(), `Hash answered ${r.status()}: ${await refusalText(r)}`).toBe(true);
    const answer = unwrapPayload<{ digest?: string }>(await r.json());
    expect(b64Hex(answer.digest ?? ''), 'the server digest is not SHA-256 of the text typed').toBe(expected.toString('hex'));
    await expect(systemPage.getByTestId('hash-digest')).toHaveText(expected.toString('hex'));
  });

  test('Random shows the bytes the server answers', async ({ systemPage, baseURL }) => {
    const sdk = systemSdk(systemPage, baseURL);
    const caps = await kmsCapabilities(sdk);
    requireOffered(caps, RANDOM_OP);
    await openTools(systemPage);
    await systemPage.getByLabel('Byte count', { exact: true }).fill('16');
    const r = await press(systemPage, 'Generate Random', 'POST', RANDOM_PATH);
    expect(r.ok(), `Random answered ${r.status()}: ${await refusalText(r)}`).toBe(true);
    const answer = unwrapPayload<{ bytes?: string }>(await r.json());
    expect(Buffer.from(answer.bytes ?? '', 'base64').length).toBe(16);
    await expect(systemPage.getByTestId('kms-random-bytes')).toHaveText(b64Hex(answer.bytes ?? ''));
  });

  // The page withholds HMAC compute and verify until the go-quicbaas pin bump
  // (#2735) adopts go-quicbaas#1782. The tests that press the HMAC
  // buttons below are fixme until then; drop this test and unfix them with it.
  test('HMAC compute and verify are withheld until the go-quicbaas pin bump (#2735)', async ({ systemPage }) => {
    const seen: string[] = [];
    systemPage.on('request', (req) => {
      if (req.method() === 'POST' && new URL(req.url()).pathname.startsWith('/api/v1/kms/hmac')) seen.push(req.url());
    });
    await openTools(systemPage);
    await expect(systemPage.getByTestId('hmac-withheld')).toHaveText(HMAC_WITHHELD);
    for (const name of ['Compute HMAC', 'Verify HMAC']) {
      const button = systemPage.getByRole('button', { name, exact: true });
      await expect(button).toBeDisabled();
      await expect(button).toHaveAttribute('title', HMAC_WITHHELD);
      await button.click({ force: true });
    }
    expect(seen).toEqual([]);
  });

  test.fixme('HMAC compute is withheld when the server does not offer it (go-quicbaas#1782, pin bump #2735)', async ({ systemPage, baseURL }) => {
    const sdk = systemSdk(systemPage, baseURL);
    const caps = await kmsCapabilities(sdk);
    test.skip(caps[HMAC_OP].enabled, 'the server offers HMAC compute');
    await expectWithheld(systemPage, 'Compute HMAC', caps[HMAC_OP], 'POST', hmacPath(HMAC_KEY));
  });

  test.fixme('HMAC verify is withheld when the server offers compute but not verify (go-quicbaas#1782, pin bump #2735)', async ({ systemPage, baseURL }) => {
    const sdk = systemSdk(systemPage, baseURL);
    const caps = await kmsCapabilities(sdk);
    test.skip(!caps[HMAC_OP].enabled || caps[VERIFY_OP].enabled, 'verify is offered, or compute is not');
    await expectWithheld(systemPage, 'Verify HMAC', caps[VERIFY_OP], 'POST', verifyPath(HMAC_KEY));
  });

  test.fixme('HMAC computes with a created key and rejects a tampered MAC (go-quicbaas#1782, pin bump #2735)', async ({ systemPage, baseURL }) => {
    const sdk = systemSdk(systemPage, baseURL);
    const caps = await kmsCapabilities(sdk);
    test.skip(!caps[HMAC_OP].enabled || !caps[VERIFY_OP].enabled || !caps[CREATE_KEY_OP].enabled, 'HMAC or key create not offered');
    const made: string[] = [];
    try {
      const key = await createKey(sdk, HMAC_KEY, HMAC_USAGE, made);
      await openTools(systemPage);
      await systemPage.getByLabel('HMAC key name', { exact: true }).fill(key);
      await systemPage.getByLabel('Message', { exact: true }).fill('real-server crypto tools');
      const r = await press(systemPage, 'Compute HMAC', 'POST', hmacPath(key));
      expect(r.ok(), `HMAC answered ${r.status()}: ${await refusalText(r)}`).toBe(true);
      const answer = unwrapPayload<{ hmac?: string }>(await r.json());
      expect(answer.hmac).toBeTruthy();
      const mac = systemPage.getByLabel('HMAC (base64)', { exact: true });
      await expect(mac).toHaveValue(answer.hmac ?? '');

      await mac.fill(tamper(answer.hmac ?? ''));
      const t = await press(systemPage, 'Verify HMAC', 'POST', verifyPath(key));
      expect(t.ok(), `Verify answered ${t.status()}: ${await refusalText(t)}`).toBe(true);
      expect(unwrapPayload<{ valid?: boolean }>(await t.json()).valid).toBe(false);
      await expect(systemPage.getByTestId('hmac-verdict')).toHaveText('Invalid');
    } finally {
      await deleteKeys(sdk, made);
    }
  });

  // Upstream gap in go-quicbaas v0.12.0-alpha: MemoryCryptoManager keys
  // each HMAC with a fresh random data key (KMSService.GenerateDataKey), so
  // the server answers valid=false for the MAC it just computed. Fixed by
  // go-quicbaas#1782, whose regression test lives upstream; unfix this in
  // the pin bump #2735.
  test.fixme('HMAC verifies the MAC it computed with a created key (go-quicbaas#1782, pin bump #2735)', async ({ systemPage, baseURL }) => {
    const sdk = systemSdk(systemPage, baseURL);
    const caps = await kmsCapabilities(sdk);
    test.skip(!caps[HMAC_OP].enabled || !caps[VERIFY_OP].enabled || !caps[CREATE_KEY_OP].enabled, 'HMAC or key create not offered');
    const made: string[] = [];
    try {
      const key = await createKey(sdk, HMAC_KEY, HMAC_USAGE, made);
      await openTools(systemPage);
      await systemPage.getByLabel('HMAC key name', { exact: true }).fill(key);
      await systemPage.getByLabel('Message', { exact: true }).fill('real-server crypto tools');
      const r = await press(systemPage, 'Compute HMAC', 'POST', hmacPath(key));
      expect(r.ok(), `HMAC answered ${r.status()}: ${await refusalText(r)}`).toBe(true);
      const v = await press(systemPage, 'Verify HMAC', 'POST', verifyPath(key));
      expect(v.ok(), `Verify answered ${v.status()}: ${await refusalText(v)}`).toBe(true);
      expect(unwrapPayload<{ valid?: boolean }>(await v.json()).valid).toBe(true);
      await expect(systemPage.getByTestId('hmac-verdict')).toHaveText('Valid');
    } finally {
      await deleteKeys(sdk, made);
    }
  });

  test.fixme('HMAC shows the server refusal for a key it does not hold (go-quicbaas#1782, pin bump #2735)', async ({ systemPage, baseURL }) => {
    const sdk = systemSdk(systemPage, baseURL);
    const caps = await kmsCapabilities(sdk);
    test.skip(!caps[HMAC_OP].enabled, 'the server does not offer HMAC compute');
    const key = unknownKey(HMAC_KEY);
    await openTools(systemPage);
    await systemPage.getByLabel('HMAC key name', { exact: true }).fill(key);
    await systemPage.getByLabel('Message', { exact: true }).fill('real-server crypto tools');
    const r = await press(systemPage, 'Compute HMAC', 'POST', hmacPath(key));
    expect(r.ok()).toBe(false);
    await expectRefusal(systemPage, r, 'HMAC failed', 'hmac-verdict');
  });

  // Every /api/v1/kms route refuses a caller outside the system tenant: the
  // administrator of a freshly registered tenant gets the guard's 403 and
  // the page shows the refusal, with no digest.
  test('a tenant administrator is refused every KMS route', async ({ adminPage, sdk }) => {
    const caps = await kmsCapabilities(sdk);
    // The route is offered; the tenant guard refuses the caller.
    requireOffered(caps, HASH_OP);
    await openTools(adminPage);
    await adminPage.getByLabel('Data to hash', { exact: true }).fill('real-server crypto tools');
    const r = await press(adminPage, 'Hash', 'POST', HASH_PATH);
    expect(r.status()).toBe(403);
    expect(await refusalText(r)).toContain('caller is not a member of the required tenant');
    await expectRefusal(adminPage, r, 'Hash failed', 'hash-digest');
  });

  test('Data key shows both keys the server answers under a created key', async ({ systemPage, baseURL }) => {
    const sdk = systemSdk(systemPage, baseURL);
    const caps = await kmsCapabilities(sdk);
    requireOffered(caps, DATA_KEY_OP);
    requireOffered(caps, CREATE_KEY_OP);
    requireOffered(caps, DECRYPT_OP);
    const made: string[] = [];
    try {
      const kek = await createKey(sdk, KEK, WRAP_USAGE, made);
      await openTools(systemPage);
      await systemPage.getByLabel('Key encryption key name', { exact: true }).fill(kek);
      const r = await press(systemPage, 'Generate Data Key', 'POST', DATA_KEY_PATH);
      expect(r.ok(), `Data key answered ${r.status()}: ${await refusalText(r)}`).toBe(true);
      const answer = unwrapPayload<{ plaintext_key?: string; encrypted_key?: string }>(await r.json());
      expect(answer.plaintext_key).toBeTruthy();
      expect(answer.encrypted_key).toBeTruthy();
      await expect(systemPage.getByTestId('data-key-plaintext')).toHaveText(answer.plaintext_key ?? '');
      await expect(systemPage.getByTestId('data-key-encrypted')).toHaveText(answer.encrypted_key ?? '');
      // The encrypted copy is the data key: the key encryption key decrypts
      // it back to the plaintext key the page shows.
      const opened = await systemPage.context().request.post(new URL(decryptPath(kek), baseURL).href, {
        data: { ciphertext: answer.encrypted_key },
        failOnStatusCode: false,
      });
      expect(opened.ok(), `Decrypt answered ${opened.status()}: ${await opened.text()}`).toBe(true);
      const recovered = unwrapPayload<{ plaintext?: string }>(await opened.json());
      expect(recovered.plaintext).toBeTruthy();
      expect(b64Hex(recovered.plaintext ?? '')).toBe(b64Hex(answer.plaintext_key ?? ''));
    } finally {
      await deleteKeys(sdk, made);
    }
  });

  test('Data key shows the server refusal for a key it does not hold', async ({ systemPage, baseURL }) => {
    const sdk = systemSdk(systemPage, baseURL);
    const caps = await kmsCapabilities(sdk);
    requireOffered(caps, DATA_KEY_OP);
    await openTools(systemPage);
    await systemPage.getByLabel('Key encryption key name', { exact: true }).fill(unknownKey(KEK));
    const r = await press(systemPage, 'Generate Data Key', 'POST', DATA_KEY_PATH);
    expect(r.ok()).toBe(false);
    await expectRefusal(systemPage, r, 'Data key failed', 'data-key-plaintext');
  });

  test('Wrapped data key shows what the server answers under a created key', async ({ systemPage, baseURL }) => {
    const sdk = systemSdk(systemPage, baseURL);
    const caps = await kmsCapabilities(sdk);
    requireOffered(caps, WRAPPED_OP);
    requireOffered(caps, CREATE_KEY_OP);
    const made: string[] = [];
    try {
      const wrapping = await createKey(sdk, WRAPPING_KEY, WRAP_USAGE, made);
      await openTools(systemPage);
      await systemPage.getByLabel('Wrapping key name', { exact: true }).fill(wrapping);
      const r = await press(systemPage, 'Generate Wrapped Key', 'POST', WRAPPED_PATH);
      expect(r.ok(), `Wrapped data key answered ${r.status()}: ${await refusalText(r)}`).toBe(true);
      const answer = unwrapPayload<{ wrapped_key?: string }>(await r.json());
      expect(answer.wrapped_key).toBeTruthy();
      await expect(systemPage.getByTestId('wrapped-key')).toHaveText(answer.wrapped_key ?? '');
    } finally {
      await deleteKeys(sdk, made);
    }
  });

  test('Wrapped data key shows the server refusal for a key it does not hold', async ({ systemPage, baseURL }) => {
    const sdk = systemSdk(systemPage, baseURL);
    const caps = await kmsCapabilities(sdk);
    requireOffered(caps, WRAPPED_OP);
    await openTools(systemPage);
    await systemPage.getByLabel('Wrapping key name', { exact: true }).fill(unknownKey(WRAPPING_KEY));
    const r = await press(systemPage, 'Generate Wrapped Key', 'POST', WRAPPED_PATH);
    expect(r.ok()).toBe(false);
    await expectRefusal(systemPage, r, 'Wrapped data key failed', 'wrapped-key');
  });
});
