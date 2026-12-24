import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { commandState } from '../src/collect.ts'
import { scoreV4, severityV4 } from '../src/cvss.ts'
import { isMajorJump, rank, type Finding, type Formula, type OsvRecord } from '../src/rank.ts'

const formula = (over: Partial<Formula> = {}): Formula => ({ latest: '1.1.0', pinned: false, requested: true, usedBy: [], command: 'active', ...over })
const finding = (name: string, ids: string[], severity = 'HIGH'): Finding => ({
  formula: name, version: '1.0.0', tag: 'v1.0.0', vulnerabilities: ids.map((id) => ({ id, severity, summary: id })),
})
const record = (id: string, over: { versions?: string[]; fixed?: boolean; v4?: string } = {}): OsvRecord => ({
  id,
  published: '2026-12-01T00:00:00Z',
  severity: over.v4 ? [{ type: 'CVSS_V4', score: over.v4 }] : [],
  affected: [{ versions: over.versions ?? ['v1.0.0'], ranges: [{ events: over.fixed === false ? [{}] : [{ fixed: 'abc' }] }] }],
})
const run = (findings: Finding[], formulae: Record<string, Formula>, records: OsvRecord[], exploited: string[] = []) =>
  rank({ findings, formulae: new Map(Object.entries(formulae)), records: new Map(records.map((r) => [r.id, r])), exploited: new Map(exploited.map((id) => [id, 'Acme Server'])), now: new Date('2026-12-11T00:00:00Z') })

test('many vulnerabilities in one package become one fix', () => {
  const { fixes, unfixed } = run([finding('a', ['X1', 'X2', 'X3'])], { a: formula() }, ['X1', 'X2', 'X3'].map((id) => record(id)))
  assert.equal(fixes.length, 1)
  assert.equal(fixes[0].fixes.length, 3)
  assert.equal(fixes[0].daysKnown, 10)
  assert.deepEqual(unfixed, [])
})

test('an upgrade is not called a fix when it is still affected, has no fix, or has no record', () => {
  const { fixes, unfixed } = run([finding('a', ['STILL', 'NOFIX', 'NORECORD'])], { a: formula() }, [
    record('STILL', { versions: ['v1.0.0', 'v1.1.0'] }), record('NOFIX', { fixed: false }),
  ])
  assert.deepEqual(fixes, [])
  assert.equal(unfixed[0].ids.length, 3)
  assert.equal(unfixed[0].upgradeWontHelp, true)
})

test("a Homebrew rebuild of the same version isn't a fix", () => {
  assert.deepEqual(run([finding('a', ['X'])], { a: formula({ latest: '1.0.0_1' }) }, [record('X')]).fixes, [])
})

test('exploited beats severity, then severity, then the copy you run', () => {
  const { fixes } = run(
    [finding('shadowed', ['A']), finding('active', ['B']), finding('critical', ['C'], 'CRITICAL'), finding('exploited', ['D'], 'LOW')],
    { shadowed: formula({ command: 'shadowed', requested: false }), active: formula(), critical: formula({ command: 'none' }), exploited: formula() },
    ['A', 'B', 'C', 'D'].map((id) => record(id)),
    ['D'],
  )
  assert.deepEqual(fixes.map((f) => f.formula), ['exploited', 'critical', 'active', 'shadowed'])
})

test('severity comes from CVSS v4 when Homebrew says UNKNOWN, and stays unknown otherwise', () => {
  const v4 = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'
  const { fixes } = run([finding('a', ['X'], 'UNKNOWN'), finding('b', ['Y'], 'UNKNOWN')], { a: formula(), b: formula() }, [record('X', { v4 }), record('Y')])
  assert.deepEqual(fixes.map((f) => f.severity), ['CRITICAL', 'UNKNOWN'])
})

test('CVSS v4 scores match the published examples', () => {
  assert.equal(scoreV4('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'), 9.3)
  assert.equal(scoreV4('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H'), 10)
  assert.equal(scoreV4('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N'), 0)
  assert.equal(severityV4('nonsense'), 'UNKNOWN')
})

test('Windows-only vulnerabilities are set aside', () => {
  const f = finding('a', ['X'])
  f.vulnerabilities[0].summary = 'Command injection on Windows'
  const { fixes, unfixed, windowsOnly } = run([f], { a: formula() }, [record('X')])
  assert.deepEqual([fixes, unfixed, windowsOnly], [[], [], ['X']])
})

test('major jumps treat 0.x minors as breaking', () => {
  assert.equal(isMajorJump('14.4.0', '15.2.0'), true)
  assert.equal(isMajorJump('0.6.0', '0.7.0'), true)
  assert.equal(isMajorJump('2.36.44', '2.44.8'), false)
})

test('commandState finds which copy the shell runs', () => {
  const root = mkdtempSync(join(tmpdir(), 'fixfirst-'))
  try {
    for (const dir of ['keg/bin', 'linked', 'other']) mkdirSync(join(root, dir), { recursive: true })
    for (const file of ['keg/bin/tool', 'other/tool']) { writeFileSync(join(root, file), ''); chmodSync(join(root, file), 0o755) }
    symlinkSync(join(root, 'keg/bin/tool'), join(root, 'linked/tool'))
    const state = (formula: string, ...dirs: string[]) => commandState(formula, join(root, 'keg'), dirs.map((d) => join(root, d)).join(':'))
    assert.equal(state('tool', 'linked', 'other'), 'active')
    assert.equal(state('tool', 'other', 'linked'), 'shadowed')
    assert.equal(state('tool'), 'none')
    // Only a side command comes from the keg: the main one still decides.
    writeFileSync(join(root, 'keg/bin/side'), '')
    symlinkSync(join(root, 'keg/bin/side'), join(root, 'linked/side'))
    assert.equal(state('tool@3', 'other', 'linked'), 'shadowed')
  } finally {
    rmSync(root, { recursive: true })
  }
})
