// @vitest-environment node
import fs from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import { webPath } from './web-path'

// #2033 slice 1 (docs/plans/2033.md): the guard that keeps "every control in
// web/src/app is gated" true.
//   (a) every op string literal in a non-test file under web/src is a served
//       route (a line of routes.golden) or is named in NOT_SERVED;
//   (b) no NOT_SERVED entry is served, so it goes when the server serves it;
//   (c) every page.tsx and *-client.tsx under web/src/app reads the
//       capability gate, wraps a dynamic route's client, or is named in
//       EXEMPT (with a reason).

const goldenPath = path.resolve(process.cwd(), '..', 'pkg', 'webservice', 'v1', 'testdata', 'routes.golden')
const served = new Set(
  fs
    .readFileSync(goldenPath, 'utf8')
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l !== ''),
)

// Ops a page gates on that the server does not serve: each is the route its
// SDK method requests, and reads "not offered by this server" through
// useCapabilities until the server serves it. Slice 6 adds the time series
// ops here.
const NOT_SERVED: string[] = [
  // kms/page.tsx: kms.exportKey
  'POST /api/v1/kms/keys/{name}/export',
  // storage/backup/page.tsx
  'POST /api/v1/quicbaas/backups/{backup_id}/restore',
  'DELETE /api/v1/quicbaas/backups/{backup_id}',
  // storage/objects/page.tsx: object upload
  'POST /api/v1/quicbaas/storage/buckets/{name}/objects',
  // storage/vector/page.tsx
  'POST /api/v1/quicbaas/vector/search',
  'DELETE /api/v1/quicbaas/vector/namespaces/{name}',
  // storage/timeseries/page.tsx: quicBaaSTimeSeries query, aggregate, deleteRange
  'POST /api/v1/quicbaas/timeseries/query',
  'POST /api/v1/quicbaas/timeseries/aggregate',
  'POST /api/v1/quicbaas/timeseries/delete',
  // tenant/invitations/page.tsx
  'POST /api/v1/invitations/{id:[0-9]+}/resend',
  // components/security/factor-list.tsx: auth-factors-api
  'POST /api/v1/users/{id}/factors',
  'PATCH /api/v1/users/{id}/factors/{factor_id}/label',
  'PUT /api/v1/users/{id}/factors/{factor_id}/rotate',
  'DELETE /api/v1/users/{id}/factors/{factor_id}',
]

// Pages under web/src/app that are not gated, each with its reason. Paths are
// relative to web/src/app.
const BEFORE_LOGIN =
  'outside the dashboard shell: GET /api/v1/capabilities answers only an authenticated caller, so a gate would disable login itself (plan 2033, owner question 1)'
const EXEMPT: Record<string, string> = {
  'auth/login/page.tsx': BEFORE_LOGIN,
  'auth/webauthn/page.tsx': BEFORE_LOGIN,
  'logout/page.tsx': BEFORE_LOGIN,
  'page.tsx': BEFORE_LOGIN,
  'protected/page.tsx': BEFORE_LOGIN,
  'admin/invitations/page.tsx': BEFORE_LOGIN,
  'admin/tenant/page.tsx': BEFORE_LOGIN,
  '(dashboard)/kms/encrypt/page.tsx':
    'placeholder: its four buttons are permanently disabled and it calls no server operation',
}

const srcDir = webPath('src')
const appDir = webPath('src/app')

function walk(dir: string): string[] {
  const out: string[] = []
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) out.push(...walk(full))
    else if (entry.isFile()) out.push(full)
  }
  return out
}

const isTest = (f: string) => /\.test\.tsx?$/.test(f)
const sourceFiles = walk(srcDir).filter((f) => /\.tsx?$/.test(f) && !isTest(f))

// A whole string literal of the op shape: 'METHOD /api/v1/...' in single,
// double or back quotes (a template with a substitution is not an op).
const OP_LITERAL = /(['"`])((?:GET|POST|PUT|PATCH|DELETE) \/api\/v1\/[^'"`\s$]*)\1/g

// Comments name routes in prose (`POST /api/v1/bmc/{profileID}/power`); only
// code is checked. A block comment is dropped only where it opens a line, so
// a string such as 'image/*' cannot start one.
function withoutComments(source: string): string {
  return source.replace(/^\s*\/\*[\s\S]*?\*\//gm, '').replace(/^\s*\/\/.*$/gm, '')
}

function opLiterals(): { file: string; op: string }[] {
  const out: { file: string; op: string }[] = []
  for (const file of sourceFiles) {
    const source = withoutComments(fs.readFileSync(file, 'utf8'))
    for (const m of source.matchAll(OP_LITERAL)) {
      out.push({ file: path.relative(srcDir, file), op: m[2] })
    }
  }
  return out
}

const IMPORTS_GATE = /\bimport\s+(?:type\s+)?\{[^}]*\b(?:Gated|NotEnabled)\b[^}]*\}\s*from\s*['"][^'"]+['"]/
const CALLS_HOOK = /\buseCapabilities\s*\(/

function readsGate(file: string): boolean {
  const source = fs.readFileSync(file, 'utf8')
  return IMPORTS_GATE.test(source) || CALLS_HOOK.test(source)
}

function wrapsClient(file: string): boolean {
  if (path.basename(file) !== 'page.tsx') return false
  return fs.readdirSync(path.dirname(file)).some((n) => n.endsWith('-client.tsx'))
}

// Pages that render only feature cards: each card holds the page's controls
// and reads the gate itself, so the page passes when it imports every card
// named here and each of them reads the gate. Card paths are relative to
// web/src.
const CARD_WRAPPERS: Record<string, string[]> = {
  '(dashboard)/tenant/barrier/page.tsx': [
    'components/features/tenant/tenant-barrier-card.tsx',
    'components/features/tenant/tenant-dek-card.tsx',
  ],
  '(dashboard)/tenant/directory/page.tsx': ['components/features/tenant/tenant-directory-card.tsx'],
}

function importsModule(file: string, card: string): boolean {
  const spec = '@/' + card.replace(/\.tsx?$/, '')
  return fs.readFileSync(file, 'utf8').includes(`from '${spec}'`)
}

function wrapsGatedCards(rel: string): boolean {
  const cards = CARD_WRAPPERS[rel]
  if (!cards) return false
  const file = path.join(appDir, rel)
  return cards.every((card) => importsModule(file, card) && readsGate(path.join(srcDir, card)))
}

const pages = walk(appDir)
  .filter((f) => !isTest(f) && (path.basename(f) === 'page.tsx' || f.endsWith('-client.tsx')))
  .map((f) => path.relative(appDir, f).split(path.sep).join('/'))
  .sort()

describe('capability gate coverage', () => {
  it('reads the route golden and the app tree', () => {
    expect(served.has('GET /api/v1/capabilities')).toBe(true)
    expect(pages.length).toBeGreaterThan(0)
    expect(opLiterals().length).toBeGreaterThan(0)
  })

  it('every gated op is a served route', () => {
    const stale = opLiterals()
      .filter(({ op }) => !served.has(op) && !NOT_SERVED.includes(op))
      .map(({ file, op }) => `${file}: ${op}`)
    expect(stale, 'op strings that are not a routes.golden line and not in NOT_SERVED').toEqual([])
  })

  it('no not-served op is served', () => {
    expect(NOT_SERVED.filter((op) => served.has(op))).toEqual([])
  })

  it('every page reads the capability gate', () => {
    const ungated = pages.filter((rel) => {
      if (rel in EXEMPT) return false
      const file = path.join(appDir, rel)
      return !readsGate(file) && !wrapsClient(file) && !wrapsGatedCards(rel)
    })
    expect(ungated, 'pages with no Gated, NotEnabled or useCapabilities, not EXEMPT').toEqual([])
  })

  it('every card wrapper is a page that exists and renders only gated cards', () => {
    for (const [rel, cards] of Object.entries(CARD_WRAPPERS)) {
      expect(pages, rel).toContain(rel)
      expect(cards.length, rel).toBeGreaterThan(0)
      for (const card of cards) {
        expect(fs.existsSync(path.join(srcDir, card)), card).toBe(true)
        expect(importsModule(path.join(appDir, rel), card), `${rel} imports ${card}`).toBe(true)
        expect(readsGate(path.join(srcDir, card)), `${card} reads the gate`).toBe(true)
      }
    }
  })

  // Tenant 16:39Z ruling on plan 2033 question 1: the pages rendered before a
  // session exists are not gated and fetch no capabilities, so they render
  // without an answer from GET /api/v1/capabilities.
  it('no page before login reads the capability gate', () => {
    const beforeLogin = Object.keys(EXEMPT).filter((rel) => EXEMPT[rel] === BEFORE_LOGIN)
    expect(beforeLogin.length).toBe(7)
    const gated = beforeLogin.filter((rel) => readsGate(path.join(appDir, rel)))
    expect(gated, 'pre-login pages that read the capability gate').toEqual([])
  })

  it('every EXEMPT entry is a page that exists, named once', () => {
    const named = Object.keys(EXEMPT)
    expect(named.filter((rel) => !pages.includes(rel))).toEqual([])
    expect(new Set(named).size).toBe(named.length)
    for (const reason of Object.values(EXEMPT)) expect(reason).not.toBe('')
  })
})
