// @vitest-environment node
import fs from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import { webPath } from './web-path'

const matrixPath = path.resolve(process.cwd(), '..', 'docs', 'ui', 'coverage-matrix.md')
const lines = fs.readFileSync(matrixPath, 'utf8').split('\n')

const spec = '`real-server/compute.spec.ts`'
const detailSpec = '`real-server/compute-vm-detail.spec.ts`'
const migrationsSpec = '`real-server/compute-migrations.spec.ts`'

const coveredRows = [
  `| \`ComputeService.SuspendVM\` | \`POST /vms/{id}/suspend\` | \`(dashboard)/compute/vms/[id]/page.tsx\` | - | ${spec} | covered |`,
  `| \`ComputeService.ResumeVM\` | \`POST /vms/{id}/resume\` | \`(dashboard)/compute/vms/[id]/page.tsx\` | - | ${spec} | covered |`,
  `| \`ComputeService.GetVM\` | \`GET /vms/{id}\` | \`(dashboard)/compute/vms/[id]/page.tsx\` | - | ${spec} | covered |`,
  `| \`ComputeService.CreateSnapshot\` | \`POST /vms/{id}/snapshots\` | \`(dashboard)/compute/snapshots/page.tsx\` | - | ${spec} | covered |`,
  `| \`ComputeService.GetSnapshot\` | \`GET /vms/{id}/snapshots/{snapshotId}\` | \`(dashboard)/compute/snapshots/[snapshotId]/page.tsx\` | - | ${spec} | covered |`,
  `| \`ComputeService.GetVMMetrics\` | \`GET /vms/{id}/metrics\` | \`(dashboard)/compute/vms/[id]/page.tsx\` | - | ${detailSpec} | covered |`,
  `| \`ComputeService.AttachDisk\` | \`POST /vms/{id}/disks\` | \`(dashboard)/compute/vms/[id]/page.tsx\` | - | ${detailSpec} | covered |`,
  `| \`ComputeService.DetachDisk\` | \`DELETE /vms/{id}/disks/{diskId}\` | \`(dashboard)/compute/vms/[id]/page.tsx\` | - | ${detailSpec} | covered |`,
  `| \`ComputeService.ResizeDisk\` | \`PATCH /vms/{id}/disks/{diskId}\` | \`(dashboard)/compute/vms/[id]/page.tsx\` | - | ${detailSpec} | covered |`,
  `| \`ComputeService.MigrateVM\` | \`POST /vms/{id}/migrate\` | \`(dashboard)/compute/vms/[id]/page.tsx\` | - | ${detailSpec} | covered |`,
  `| \`ComputeService.AttestVM\` | \`POST /vms/{id}/attest\` | \`(dashboard)/compute/vms/[id]/page.tsx\` | - | ${detailSpec} | covered |`,
  `| \`ComputeService.PrepareMigration\` | \`POST /migrations/prepare\` | \`(dashboard)/compute/migrations/page.tsx\` | - | ${migrationsSpec} | covered |`,
  `| \`ComputeService.FinalizeMigration\` | \`POST /migrations/{receiverId}/finalize\` | \`(dashboard)/compute/migrations/page.tsx\` | - | ${migrationsSpec} | covered |`,
]

function lastCell(line: string): string {
  const cells = line.split('|').map((c) => c.trim())
  // A table row starts and ends with '|', so the last cell is second from the end.
  return cells[cells.length - 2]
}

describe('coverage matrix: ComputeService (1/2)', () => {
  it('lists the operations the compute pages perform as covered by the real-server spec', () => {
    for (const row of coveredRows) {
      expect(lines.filter((l) => l === row), row).toHaveLength(1)
    }
  })

  it('counts the ComputeService summary row from its operation rows', () => {
    const ops = lines.filter((l) => l.startsWith('| `ComputeService.'))
    const counts = { covered: 0, partial: 0, missing: 0, notUI: 0, blocked: 0 }
    for (const l of ops) {
      const status = lastCell(l)
      if (status === 'covered') counts.covered++
      // gated-off counts as partial in the summary (the legend says so).
      else if (status === 'partial' || status.startsWith('gated-off: ')) counts.partial++
      else if (status === 'missing') counts.missing++
      else if (status.startsWith('not-UI')) counts.notUI++
      else if (status.startsWith('blocked')) counts.blocked++
      else throw new Error(`unknown status in: ${l}`)
    }
    const summary = lines.filter((l) => l.startsWith('| ComputeService |'))
    expect(summary).toHaveLength(1)
    expect(summary[0]).toBe('| ComputeService | 37 | 28 | 4 | 0 | 5 | 0 |')
    expect(
      `| ComputeService | ${ops.length} | ${counts.covered} | ${counts.partial} | ${counts.missing} | ${counts.notUI} | ${counts.blocked} |`,
    ).toBe(summary[0])
  })

  it('names page files that exist', () => {
    for (const page of [
      'src/app/(dashboard)/compute/vms/[id]/page.tsx',
      'src/app/(dashboard)/compute/snapshots/page.tsx',
      'src/app/(dashboard)/compute/snapshots/[snapshotId]/page.tsx',
      'src/app/(dashboard)/compute/migrations/page.tsx',
    ]) {
      expect(fs.existsSync(webPath(page)), page).toBe(true)
    }
  })
})

const containersSpec = '`real-server/compute-containers.spec.ts`'
const containerPage = '`(dashboard)/compute/containers/[id]/page.tsx`'

const coveredRows2 = [
  `| \`ComputeService.VerifyVMAttestation\` | \`POST /vms/{id}/attest/verify\` | \`(dashboard)/compute/vms/[id]/page.tsx\` | - | ${detailSpec} | covered |`,
]

// The live container tests skip in CI (the test daemon refuses
// CreateContainer), so no row they alone exercise may say covered: those rows
// read gated-off with the reason.
const liveSkipped = 'gated-off: the CI test daemon refuses CreateContainer, so the live container tests skip'
const partialRows2 = [
  `| \`ComputeService.GetContainer\` | \`GET /containers/{id}\` | ${containerPage} | - | ${containersSpec} | ${liveSkipped} |`,
  `| \`ComputeService.ExecContainer\` | \`POST /containers/{id}/exec\` | ${containerPage} | - | ${containersSpec} | ${liveSkipped} |`,
  `| \`ComputeService.GetContainerMetrics\` | \`GET /containers/{id}/metrics\` | ${containerPage} | - | ${containersSpec} | ${liveSkipped} |`,
  `| \`ComputeService.AttestContainer\` | \`POST /containers/{id}/attest\` | ${containerPage} | - | ${containersSpec} | ${liveSkipped} |`,
]

const vmDetailSpecPath = path.resolve(process.cwd(), 'e2e/real-server/compute-vm-detail.spec.ts')
const containersSpecPath = path.resolve(process.cwd(), 'e2e/real-server/compute-containers.spec.ts')

function readSpec(name: string): string {
  const file = name === 'compute-vm-detail.spec.ts' ? vmDetailSpecPath : containersSpecPath
  return fs.readFileSync(file, 'utf8')
}

describe('coverage matrix: ComputeService (2/2)', () => {
  it('lists VerifyVMAttestation as covered by a spec that visits its page', () => {
    for (const row of coveredRows2) {
      expect(lines.filter((l) => l === row), row).toHaveLength(1)
    }
  })

  it('lists the container detail operations as gated-off while their live tests skip in CI', () => {
    for (const row of partialRows2) {
      expect(lines.filter((l) => l === row), row).toHaveLength(1)
    }
  })

  it('each cited spec checks the op its row covers', () => {
    const vmDetail = readSpec('compute-vm-detail.spec.ts')
    expect(vmDetail).toContain("'POST /api/v1/compute/vms/{id}/attest/verify'")
    const containers = readSpec('compute-containers.spec.ts')
    for (const op of [
      'GET /api/v1/compute/containers/{id}',
      'GET /api/v1/compute/containers/{id}/metrics',
      'POST /api/v1/compute/containers/{id}/exec',
      'POST /api/v1/compute/containers/{id}/attest',
    ]) {
      expect(containers, op).toContain(`'${op}'`)
    }
  })

  it('names the container detail page file', () => {
    const page = path.resolve(process.cwd(), 'src/app/(dashboard)/compute/containers/[id]/page.tsx')
    expect(fs.existsSync(page), 'src/app/(dashboard)/compute/containers/[id]/page.tsx').toBe(true)
  })
})

describe('coverage matrix: ComputeService proposed slices', () => {
  it('lists slice 1 as done and slice 2 with its gated-off operations', () => {
    const slice1 = lines.filter((l) => l.startsWith('7. **ComputeService (1/2)'))
    const slice2 = lines.filter((l) => l.startsWith('8. **ComputeService (2/2)'))
    expect(slice1).toHaveLength(1)
    expect(slice2).toHaveLength(1)
    expect(slice1[0]).toContain('0 operations left')
    expect(slice1[0]).not.toContain('missing,')
    expect(slice1[0]).not.toContain('partial)')
    expect(slice2[0]).toContain('4 operations gated-off')
    expect(slice2[0]).not.toContain('are covered')
    expect(slice1[0]).toContain('#2044')
    for (const op of [
      'SuspendVM',
      'ResumeVM',
      'GetVM',
      'MigrateVM',
      'AttestVM',
      'GetVMMetrics',
      'AttachDisk',
      'DetachDisk',
      'ResizeDisk',
      'CreateSnapshot',
      'GetSnapshot',
      'PrepareMigration',
      'FinalizeMigration',
    ]) {
      expect(slice1[0], op).toContain(op)
    }
    expect(slice2[0]).toContain('#2045')
    for (const op of [
      'GetContainer',
      'ExecContainer',
      'AttestContainer',
      'GetContainerMetrics',
      'VerifyVMAttestation',
    ]) {
      expect(slice2[0], op).toContain(op)
    }
  })

  it('says which operations the live container flow performs', () => {
    const slice2 = lines.filter((l) => l.startsWith('8. **ComputeService (2/2)'))
    expect(slice2).toHaveLength(1)
    const line = slice2[0]
    expect(line).toContain(
      'The live container flow performs GetContainer, GetContainerMetrics, ExecContainer and AttestContainer',
    )
    expect(line).toContain('on a container it creates and removes')
    expect(line).toContain('VerifyVMAttestation is visited and gated but not performed live')
    expect(line).toContain('skip with the server\'s reason when CreateContainer is refused')
    expect(line).toContain('the CI test daemon refuses it')
    expect(line).toContain('stay gated-off (counted as partial) until a CI run performs them')
  })
})
