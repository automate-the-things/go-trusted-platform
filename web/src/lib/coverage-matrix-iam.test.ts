// @vitest-environment node
import fs from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'

// #2053: the PlatformIAMService (1/2) slice summary agrees with its rows.

const matrix = fs
  .readFileSync(path.resolve(process.cwd(), '..', 'docs', 'ui', 'coverage-matrix.md'), 'utf8')
  .split('\n')

const sliceOps = [
  'CreateGroup',
  'GetGroup',
  'UpdateGroup',
  'AddGroupMember',
  'RemoveGroupMember',
  'CheckPermission',
  'CreateToken',
  'RevokeToken',
  'VerifyToken',
  'CreateTenant',
  'GetTenant',
  'ListTenants',
  'UpdateTenant',
  'DeleteTenant',
]

function statusOf(op: string): string {
  const rows = matrix.filter((line) => line.startsWith(`| \`PlatformIAMService.${op}\` |`))
  expect(rows, op).toHaveLength(1)
  const cells = rows[0].split('|').map((c) => c.trim())
  return cells[cells.length - 2]
}

function platformctlOf(op: string): string {
  const rows = matrix.filter((line) => line.startsWith(`| \`PlatformIAMService.${op}\` |`))
  expect(rows, op).toHaveLength(1)
  return rows[0].split('|').map((c) => c.trim())[4]
}

describe('coverage matrix: PlatformIAMService platformctl views', () => {
  // cmd/platformctl/frontend/src/views: the desktop views on the row branch.
  const views: Record<string, string> = {
    CreateGroup: '`Groups.svelte`',
    GetGroup: '`Groups.svelte`',
    UpdateGroup: '`Groups.svelte`',
    AddGroupMember: '`Groups.svelte`',
    RemoveGroupMember: '`Groups.svelte`',
    CheckPermission: '`Permissions.svelte`',
    VerifyToken: '`Tokens.svelte`',
    CreateTenant: '`Tenants.svelte`',
    GetTenant: '`Tenants.svelte`',
    ListTenants: '`Tenants.svelte`',
    UpdateTenant: '`Tenants.svelte`',
    DeleteTenant: '`Tenants.svelte`',
  }

  it.each(Object.entries(views))('%s names its platformctl view', (op, view) => {
    expect(platformctlOf(op)).toBe(view)
  })

  it('marks VerifyToken and the tenant operations covered', () => {
    for (const op of ['VerifyToken', 'CreateTenant', 'GetTenant', 'ListTenants', 'UpdateTenant', 'DeleteTenant']) {
      expect(statusOf(op), op).toBe('covered')
    }
  })
})

describe('coverage matrix: PlatformIAMService (1/2)', () => {
  const slice = matrix.filter((line) => line.startsWith('16. **PlatformIAMService (1/2)'))

  it('has one slice line', () => {
    expect(slice).toHaveLength(1)
  })

  it('counts the open rows the table lists as missing and partial', () => {
    const open = sliceOps.filter((op) => ['missing', 'partial'].includes(statusOf(op)))
    const missing = open.filter((op) => statusOf(op) === 'missing').length
    const partial = open.length - missing
    expect([missing, partial]).toEqual([2, 0])
    expect(slice[0]).toContain(`${open.length} operations (${missing} missing, ${partial} partial): ${open.join(', ')}.`)
  })

  it('names the real-server spec of CreateGroup and GetGroup and marks them covered', () => {
    for (const op of ['CreateGroup', 'GetGroup']) {
      const row = matrix.find((line) => line.startsWith(`| \`PlatformIAMService.${op}\` |`))!
      expect(row.split('|').map((c) => c.trim())[5], op).toBe('`real-server/iam-groups-members.spec.ts`')
      expect(statusOf(op), op).toBe('covered')
    }
  })

  it('lists the twelve reclassified operations apart from the open ones', () => {
    const reclassified = sliceOps.filter((op) => !['missing', 'partial'].includes(statusOf(op)))
    expect(reclassified).toHaveLength(12)
    const [open, apart] = slice[0].split('Reclassified by #2053 (12 operations):')
    expect(apart, 'the slice line names the reclassified operations').toBeDefined()
    for (const op of reclassified) {
      expect(open, op).not.toMatch(new RegExp(`\\b${op}\\b`))
      expect(apart, op).toMatch(new RegExp(`\\b${op}\\b`))
    }
  })
})
