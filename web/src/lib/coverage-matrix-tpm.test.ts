import fs from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'

import { webPath } from './web-path'

// #2068: the 15 TPMService operations of coverage-matrix slice 31 are covered by a
// page that calls the SDK and a real-server spec, and the TPMService summary row and
// the slice 31 line agree with the rows.

const matrix = fs
  .readFileSync(path.resolve(process.cwd(), '..', 'docs', 'ui', 'coverage-matrix.md'), 'utf8')
  .split('\n')

const slice31 = [
  'Provision',
  'Clear',
  'GetCapabilities',
  'GetPlatformAttributes',
  'CreateEK',
  'DeleteEK',
  'ImportEKCertificate',
  'CreateSRK',
  'DeleteSRK',
  'CreateAK',
  'GetAK',
  'DeleteAK',
  'Quote',
  'VerifyQuote',
  'Certify',
]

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
  it('marks each slice 31 operation covered, with a web page and a real-server spec', () => {
    const rows = tpmRows()
    for (const op of slice31) {
      const row = rows.find((r) => r[0] === `\`TPMService.${op}\``)
      expect(row, op).toBeDefined()
      const [, , page, , spec, status] = row as string[]
      expect(status, op).toBe('covered')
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

  it('records slice 31 as covered by #2068', () => {
    const line = matrix.find((l) => l.startsWith('31. **TPMService (1/2)'))
    expect(line).toBeDefined()
    expect(line).toMatch(/\*\*: covered \(#2068\)/)
    expect(line).not.toMatch(/\d+ operations? \(\d+ missing/)
  })
})
