// @vitest-environment node
import fs from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'

// #2056: GetInvitation, GetInvitationByToken and AcceptInvitation are covered,
// so the status summary and slice 19 leave no InvitationService operation open.

const matrix = fs
  .readFileSync(path.resolve(process.cwd(), '..', 'docs', 'ui', 'coverage-matrix.md'), 'utf8')
  .split('\n')

const rows: Array<[string, string, string, string]> = [
  ['GetInvitation', 'GET /{id:[0-9]+}', '`(dashboard)/tenant/invitations/page.tsx`', '`real-server/invitations.spec.ts`'],
  ['GetInvitationByToken', 'GET /token/{token}', '`auth/webauthn/page.tsx`', '`real-server/invitation-accept.spec.ts`'],
  ['AcceptInvitation', 'POST /accept', '`auth/webauthn/page.tsx`', '`real-server/invitation-accept.spec.ts`'],
]

describe('coverage matrix: InvitationService', () => {
  it('lists the #2056 operations as covered by their real-server specs', () => {
    for (const [op, route, page, spec] of rows) {
      const row = `| \`InvitationService.${op}\` | \`${route}\` | ${page} | \`InvitationDetails.svelte\` | ${spec} | covered |`
      expect(matrix.filter((line) => line === row), op).toHaveLength(1)
    }
  })

  it('leaves no InvitationService operation partial or missing', () => {
    const open = matrix.filter(
      (line) =>
        line.startsWith('| `InvitationService.') && (line.endsWith('| partial |') || line.endsWith('| missing |')),
    )
    expect(open).toEqual([])
  })

  it('counts every InvitationService row as covered in the status summary', () => {
    expect(matrix.filter((line) => line === '| InvitationService | 7 | 7 | 0 | 0 | 0 | 0 |')).toHaveLength(1)
  })

  it('names files that exist', () => {
    const tenantPage = path.resolve(process.cwd(), 'src/app/(dashboard)/tenant/invitations/page.tsx')
    expect(fs.existsSync(tenantPage), 'src/app/(dashboard)/tenant/invitations/page.tsx').toBe(true)
    const joinPage = path.resolve(process.cwd(), 'src/app/auth/webauthn/page.tsx')
    expect(fs.existsSync(joinPage), 'src/app/auth/webauthn/page.tsx').toBe(true)
    const listSpec = path.resolve(process.cwd(), 'e2e/real-server/invitations.spec.ts')
    expect(fs.existsSync(listSpec), 'e2e/real-server/invitations.spec.ts').toBe(true)
    const acceptSpec = path.resolve(process.cwd(), 'e2e/real-server/invitation-accept.spec.ts')
    expect(fs.existsSync(acceptSpec), 'e2e/real-server/invitation-accept.spec.ts').toBe(true)
  })

  it('says the InvitationService slice has no operations left', () => {
    const slice = matrix.filter((line) => line.startsWith('19. **InvitationService'))
    expect(slice).toHaveLength(1)
    expect(slice[0]).toContain('0 operations left')
    expect(slice[0]).not.toContain('missing')
  })
})
