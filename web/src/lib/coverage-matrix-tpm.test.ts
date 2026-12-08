import fs from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'

import { webPath } from './web-path'

// #2068: of the 15 TPMService operations of coverage-matrix slice 31, ten are covered by
// a page that calls the SDK and a real-server spec that performs them (Certify included:
// the harness TPM has an IAK, so its spec requires the signed attestation); five are
// partial, with the reason in the status cell: the real-server specs stop the destructive
// EK/SRK writes at a dismissed confirm. The TPMService summary row, the Total row and the
// slice 31 line agree with the rows.

const matrix = fs
  .readFileSync(path.resolve(process.cwd(), '..', 'docs', 'ui', 'coverage-matrix.md'), 'utf8')
  .split('\n')

const slice31Covered = [
  'Provision',
  'Clear',
  'GetCapabilities',
  'GetPlatformAttributes',
  'CreateAK',
  'GetAK',
  'DeleteAK',
  'Quote',
  'VerifyQuote',
  'Certify',
]

// Operations whose real-server spec does not perform the write, with the reason the
// status cell must give.
const slice31Partial: Record<string, RegExp> = {
  CreateEK: /destructive EK\/SRK writes are not run against the shared real server/,
  DeleteEK: /destructive EK\/SRK writes are not run against the shared real server/,
  ImportEKCertificate: /destructive EK\/SRK writes are not run against the shared real server/,
  CreateSRK: /destructive EK\/SRK writes are not run against the shared real server/,
  DeleteSRK: /destructive EK\/SRK writes are not run against the shared real server/,
}

function cells(line: string): string[] {
  return line
    .split('|')
    .slice(1, -1)
    .map((c) => c.trim())
}

function tpmRows(): string[][] {
  const start = matrix.indexOf('## TPMService (`tpm.proto`)')
  expect(start, 'TPMService section').toBeGreaterThanOrEqual(0)
  const rows: string[][] = []
  for (const line of matrix.slice(start + 1)) {
    if (line.startsWith('## ')) break
    if (line.startsWith('| `TPMService.')) rows.push(cells(line))
  }
  return rows
}

function backticked(cell: string): string[] {
  return [...cell.matchAll(/`([^`]+)`/g)].map((m) => m[1])
}

describe('coverage matrix: TPMService slice 31', () => {
  it('marks each performed slice 31 operation covered, with a web page and a real-server spec', () => {
    const rows = tpmRows()
    for (const op of slice31Covered) {
      const row = rows.find((r) => r[0] === `\`TPMService.${op}\``)
      expect(row, op).toBeDefined()
      const [, , page, , spec, status] = row as string[]
      expect(status, op).toBe('covered')
      expect(backticked(page).length, op).toBeGreaterThan(0)
      expect(backticked(spec).some((s) => s.startsWith('real-server/')), op).toBe(true)
    }
  })

  it('marks each slice 31 operation its spec does not perform partial, with the reason', () => {
    const rows = tpmRows()
    for (const [op, reason] of Object.entries(slice31Partial)) {
      const row = rows.find((r) => r[0] === `\`TPMService.${op}\``)
      expect(row, op).toBeDefined()
      const [, , page, , spec, status] = row as string[]
      expect(status, op).toMatch(/^partial: /)
      expect(status, op).toMatch(reason)
      expect(backticked(page).length, op).toBeGreaterThan(0)
      expect(backticked(spec).some((s) => s.startsWith('real-server/')), op).toBe(true)
    }
  })

  it('names pages and specs that exist', () => {
    for (const [, , page, , spec] of tpmRows()) {
      for (const p of backticked(page)) {
        expect(fs.existsSync(webPath(`src/app/${p}`)), p).toBe(true)
      }
      for (const s of backticked(spec)) {
        expect(fs.existsSync(webPath(`e2e/${s}`)), s).toBe(true)
      }
    }
  })

  it('has a TPMService summary row that agrees with the rows', () => {
    const rows = tpmRows()
    const tally = (pred: (status: string) => boolean) => rows.filter((r) => pred(r[5])).length
    const want = [
      rows.length,
      tally((s) => s === 'covered'),
      tally((s) => s.startsWith('partial') || s.startsWith('gated-off')),
      tally((s) => s === 'missing'),
      tally((s) => s.startsWith('not-UI')),
      tally((s) => s.startsWith('blocked')),
    ].map(String)
    const summary = matrix.filter((line) => line.startsWith('| TPMService |'))
    expect(summary).toHaveLength(1)
    expect(cells(summary[0]).slice(1)).toEqual(want)
  })

  it('has a Total row that is the sum of the service summary rows', () => {
    const start = matrix.findIndex((l) => l.startsWith('| Area (service) |'))
    expect(start, 'summary table').toBeGreaterThanOrEqual(0)
    const sums = [0, 0, 0, 0, 0, 0]
    let total: string[] | undefined
    for (const line of matrix.slice(start + 2)) {
      if (!line.startsWith('|')) break
      const c = cells(line)
      if (c[0] === '**Total**') {
        total = c.slice(1).map((v) => v.replace(/\*/g, ''))
        break
      }
      c.slice(1).forEach((v, i) => (sums[i] += Number(v)))
    }
    expect(total, 'Total row').toBeDefined()
    expect(total).toEqual(sums.map(String))
  })

  it('records slice 31 by #2068 with its five partial operations', () => {
    const line = matrix.find((l) => l.startsWith('31. **TPMService (1/2)'))
    expect(line).toBeDefined()
    expect(line).toMatch(/\*\*: 5 operations left \(0 missing, 5 partial\)/)
    expect(line).toMatch(/Covered by #2068:.*\bCertify\b/)
    expect(line).not.toMatch(/accepts a refusal/)
    expect(line).toMatch(/#2068/)
    for (const op of Object.keys(slice31Partial)) {
      expect(line, op).toMatch(new RegExp(`\\b${op}\\b`))
    }
  })
})
