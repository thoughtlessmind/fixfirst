import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { commandState, isFixedBy, type Finding } from '../src/brew.ts'
import { scoreV4, severityV4 } from '../src/cvss.ts'
import { nodeTarget, nodeUpgrade, readTools } from '../src/node.ts'
import { findProjects, readNpmLock, readPnpmLock, safeBump } from '../src/projects.ts'
import { isMajorJump, rank, type OsvRecord, type Package, type Vuln } from '../src/rank.ts'

const vuln = (id: string, over: Partial<Vuln> = {}): Vuln => ({ id, fixed: true, severity: 'HIGH', summary: id, ...over })
const pkg = (name: string, vulns: Vuln[], over: Partial<Package> = {}): Package => ({
  name, from: '1.0.0', to: '1.1.0', vulns, command: 'active', requested: true, usedBy: [], upgrade: '', notes: [], ...over,
})
const run = (packages: Package[], records: OsvRecord[] = [], exploited: string[] = []) =>
  rank(packages, {
    records: new Map(records.map((r) => [r.id, r])),
    exploited: new Map(exploited.map((id) => [id, 'Acme Server'])),
    now: new Date('2026-12-11T00:00:00Z'),
  })
const tempDir = (t: TestContext) => {
  const root = mkdtempSync(join(tmpdir(), 'fixfirst-test-'))
  t.after(() => rmSync(root, { recursive: true }))
  return root
}

test('many vulnerabilities in one package become one fix, and the rest are reported', () => {
  const { fixes, unfixed } = run([pkg('a', [vuln('X1'), vuln('X2'), vuln('LEFT', { fixed: false })])], [{ id: 'X1', published: '2026-12-01T00:00:00Z' }])
  assert.deepEqual([fixes.length, fixes[0].fixes, fixes[0].remaining, fixes[0].daysKnown], [1, ['X1', 'X2'], ['LEFT'], 10])
  assert.equal(unfixed[0].upgradeWontHelp, false)
})

test('an upgrade that fixes nothing is not a fix', () => {
  const { fixes, unfixed } = run([pkg('a', [vuln('X', { fixed: false })])])
  assert.deepEqual([fixes, unfixed[0].upgradeWontHelp], [[], true])
})

test('exploited beats severity, then severity, then the copy you run', () => {
  const { fixes } = run(
    [
      pkg('shadowed', [vuln('A')], { command: 'shadowed', requested: false }),
      pkg('active', [vuln('B')]),
      pkg('critical', [vuln('C', { severity: 'CRITICAL' })], { command: 'none' }),
      pkg('exploited', [vuln('D', { severity: 'LOW' })]),
    ],
    [{ id: 'D', aliases: ['CVE-D'] }],
    ['CVE-D'],
  )
  assert.deepEqual(fixes.map((f) => f.name), ['exploited', 'critical', 'active', 'shadowed'])
})

test('severity falls back to the OSV rating, then CVSS v4, and otherwise stays unknown', () => {
  const v4 = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'
  const bare = (id: string) => pkg(id, [vuln(id, { severity: 'UNKNOWN' })])
  const { fixes } = run(
    [bare('none'), bare('moderate'), bare('v4'), bare('MAL-1')],
    [{ id: 'moderate', database_specific: { severity: 'MODERATE' } }, { id: 'v4', severity: [{ type: 'CVSS_V4', score: v4 }] }],
  )
  assert.deepEqual(Object.fromEntries(fixes.map((f) => [f.name, f.severity])), { v4: 'CRITICAL', 'MAL-1': 'CRITICAL', moderate: 'MEDIUM', none: 'UNKNOWN' })
})

test('Windows-only vulnerabilities are set aside', () => {
  const titles = { X: 'Command injection on Windows when spawning batch files', BOTH: 'Command injection on Windows and macOS' }
  const { fixes, windowsOnly } = run([pkg('a', Object.entries(titles).map(([id, summary]) => vuln(id, { summary })))])
  assert.deepEqual([fixes[0].fixes, windowsOnly], [['BOTH'], ['X']])
})

test('CVSS v4 scores match the published examples', () => {
  assert.equal(scoreV4('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'), 9.3)
  assert.equal(scoreV4('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H'), 10)
  assert.equal(scoreV4('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N'), 0)
  assert.equal(severityV4('nonsense'), 'UNKNOWN')
})

test('major jumps treat 0.x minors as breaking', () => {
  assert.equal(isMajorJump('14.4.0', '15.2.0'), true)
  assert.equal(isMajorJump('0.6.0', '0.7.0'), true)
  assert.equal(isMajorJump('2.36.44', '2.44.8'), false)
})

test('a Homebrew upgrade counts only when OSV has a fix and clears the new version', () => {
  const finding: Finding = { formula: 'a', version: '1.0.0', tag: 'v1.0.0', vulnerabilities: [] }
  const record = (versions: string[], fixed = 'abc'): OsvRecord => ({ id: 'X', affected: [{ versions, ranges: [{ events: [{ fixed }] }] }] })
  assert.equal(isFixedBy(finding, '1.1.0', record(['v1.0.0'])), true)
  assert.equal(isFixedBy(finding, '1.1.0', record(['v1.0.0', 'v1.1.0'])), false)
  assert.equal(isFixedBy(finding, '1.1.0', record(['v1.0.0'], '')), false)
  assert.equal(isFixedBy(finding, '1.0.0_1', record(['v1.0.0'])), false)
  assert.equal(isFixedBy(finding, '1.1.0'), false)
})

test('commandState finds which copy the shell runs', (t) => {
  const root = tempDir(t)
  for (const dir of ['keg/bin', 'linked', 'other']) mkdirSync(join(root, dir), { recursive: true })
  for (const file of ['keg/bin/tool', 'keg/bin/side', 'other/tool']) { writeFileSync(join(root, file), ''); chmodSync(join(root, file), 0o755) }
  for (const name of ['tool', 'side']) symlinkSync(join(root, 'keg/bin', name), join(root, 'linked', name))
  const state = (...dirs: string[]) => commandState('tool@3', join(root, 'keg'), dirs.map((d) => join(root, d)).join(':'))
  assert.equal(state('linked', 'other'), 'active')
  assert.equal(state('other', 'linked'), 'shadowed') // `side` still comes from the keg, but `tool` decides
  assert.equal(state(), 'none')
})

test('Node stays on its major until that major is out of support', () => {
  const releases = [{ version: 'v27.0.0', lts: false as const }, { version: 'v26.9.0', lts: 'B' }, { version: 'v26.10.0', lts: 'B' }, { version: 'v25.2.0', lts: false as const }]
  const schedule = { v25: { end: '2026-06-01' }, v26: { end: '2029-04-30' } }
  const target = (v: string) => nodeTarget(v, releases, schedule, new Date('2026-12-11'))
  assert.equal(target('26.1.0'), '26.10.0')
  assert.equal(target('26.10.0'), null)
  assert.equal(target('25.2.0'), '26.10.0')
})

test('the Node upgrade command matches how it was installed', () => {
  assert.equal(nodeUpgrade('/u/.local/share/mise/installs/node/24.1.0/bin/node', '24.1.0', '24.2.0'), 'mise install node@24.2.0')
  assert.equal(nodeUpgrade('/u/.nvm/versions/node/v24.1.0/bin/node', '24.1.0', '24.2.0'), 'nvm install 24.2.0 --reinstall-packages-from=24.1.0')
  assert.equal(nodeUpgrade('/u/.hermes/node/bin/node', '24.1.0', '24.2.0'), '')
})

test('readTools finds nested and scoped dependencies but skips linked projects', (t) => {
  const root = tempDir(t)
  const add = (path: string, name: string) => {
    mkdirSync(join(root, path), { recursive: true })
    writeFileSync(join(root, path, 'package.json'), JSON.stringify({ name, version: '1.0.0' }))
  }
  add('global/@s/tool', '@s/tool')
  add('global/@s/tool/node_modules/a', 'a')
  add('global/@s/tool/node_modules/a/node_modules/b', 'b')
  add('project', 'secret-project')
  symlinkSync(join(root, 'project'), join(root, 'global/secret-project'))
  assert.deepEqual(readTools(join(root, 'global')), [
    { name: '@s/tool', version: '1.0.0', deps: [{ name: 'a', version: '1.0.0' }, { name: 'b', version: '1.0.0' }] },
  ])
})

test('readNpmLock keeps public packages only', () => {
  const lock = {
    packages: {
      '': { name: 'app', version: '1.0.0' },
      'packages/ui': { name: '@me/ui', version: '1.0.0' },
      'node_modules/@me/ui': { resolved: 'packages/ui', link: true },
      'node_modules/a': { version: '1.0.0', resolved: 'https://registry.npmjs.org/a/-/a-1.0.0.tgz' },
      'node_modules/a/node_modules/@s/b': { version: '2.0.0' },
      'node_modules/secret': { version: '1.0.0', resolved: 'https://npm.corp.example/secret.tgz' },
      'node_modules/alias': { name: 'real', version: '3.0.0' },
    },
  }
  assert.deepEqual(readNpmLock(JSON.stringify(lock)), {
    deps: [{ name: 'a', version: '1.0.0' }, { name: '@s/b', version: '2.0.0' }, { name: 'real', version: '3.0.0' }],
    members: ['packages/ui'],
  })
  assert.throws(() => readNpmLock('{"dependencies":{}}'), /old npm 6/)
})

test('readPnpmLock reads registry packages and workspace folders', () => {
  const lock = `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      a:
        specifier: ^1.0.0
        version: 1.0.0

  packages/ui: {}

packages:

  '@s/b@2.0.0-rc.1':
    resolution: {integrity: x}

  a@1.0.0:
    resolution: {integrity: x}
    peerDependencies:
      c: 1.0.0

  secret@https://codeload.github.com/me/secret/tar.gz/abc:
    resolution: {tarball: x}

snapshots:

  d@1.0.0: {}
`
  assert.deepEqual(readPnpmLock(lock), { deps: [{ name: '@s/b', version: '2.0.0-rc.1' }, { name: 'a', version: '1.0.0' }], members: ['packages/ui'] })
  assert.throws(() => readPnpmLock("lockfileVersion: '6.0'"), /pnpm 8/)
})

test('safeBump stays on the same major and skips prereleases', () => {
  assert.equal(safeBump('16.1.6', ['16.1.6', '16.10.0', '16.9.0', '16.11.0-canary.1', '17.0.0']), '16.10.0')
  assert.equal(safeBump('0.6.1', ['0.6.2', '0.7.0']), '0.6.2')
  assert.equal(safeBump('1.2.0', ['1.1.0', '1.2.0']), null)
})

test('findProjects trusts packageManager, skips node_modules, and keeps private registries private', (t) => {
  const root = tempDir(t)
  const npm = JSON.stringify({ packages: { 'node_modules/a': { version: '1.0.0' }, 'node_modules/@corp/x': { version: '1.0.0' } } })
  const add = (dir: string, files: Record<string, string>) => {
    mkdirSync(join(root, dir), { recursive: true })
    for (const [name, text] of Object.entries(files)) writeFileSync(join(root, dir, name), text)
  }
  add('both', { 'package.json': '{"packageManager":"pnpm@10.0.0"}', 'package-lock.json': npm, 'pnpm-lock.yaml': "lockfileVersion: '9.0'\n" })
  add('scoped', { 'package.json': '{}', 'package-lock.json': npm, '.npmrc': '@corp:registry=https://npm.corp.example/\n' })
  add('private', { 'package.json': '{}', 'package-lock.json': npm, '.npmrc': 'registry=https://npm.corp.example/\n' })
  add('scoped/node_modules/dep', { 'package.json': '{}', 'package-lock.json': npm })
  add('yarn', { 'package.json': '{}', 'yarn.lock': '' })
  const { projects, warnings } = findProjects(root)
  assert.deepEqual(projects.map((p) => [p.dir.split('/').at(-1), p.manager, p.deps.map((d) => d.name)]).sort(), [['both', 'pnpm', []], ['scoped', 'npm', ['a']]])
  assert.equal(warnings.length, 3)
})
