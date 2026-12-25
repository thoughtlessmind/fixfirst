import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { commandState, isFixedBy, type Finding } from '../src/brew.ts'
import type { Manifest } from '../src/projects.ts'
import { applyIgnores, compare, parseIgnores } from '../src/history.ts'
import { readBunLock, readYarnLock } from '../src/yarn-bun.ts'
import { scoreV4, severityV4 } from '../src/cvss.ts'
import { isInstalled, isNewer, nodeTarget, nodeUpgrade, readTools } from '../src/node.ts'
import { cdTarget, findProjects, isBunPrivate, isFromRegistry, mergeCopies, projectScopes, readNpmLock, readPnpmLock, safeBump, safeWorkspace, yarnScopes } from '../src/projects.ts'
import { findSkills, reviewSkills, treeHash, type Skill, type Source } from '../src/skills.ts'
import { safeEnv } from '../src/run.ts'
import { parseYaml, toYaml } from '../src/yaml.ts'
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

test('only a higher version is newer, and a prerelease comes before its release', () => {
  for (const [a, b] of [['1.10.0', '1.9.0'], ['2.0.0', '2.0.0-beta.1'], ['2.0.0-beta.10', '2.0.0-beta.2'], ['2.0.0-beta.1', '1.0.1'], ['3.0.0-1', '2.9.9']]) {
    assert.deepEqual([isNewer(a, b), isNewer(b, a), isNewer(a, a)], [true, false, false], `${a} ${b}`)
  }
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
  assert.equal(nodeUpgrade('/u/.local/share/mise/installs/node/24.1.0/bin/node', '24.1.0', '24.2.0'), 'mise use -g node@24.2.0')
  assert.equal(nodeUpgrade('/u/.nvm/versions/node/v24.1.0/bin/node', '24.1.0', '24.2.0'), 'nvm install 24.2.0 --reinstall-packages-from=24.1.0')
  assert.equal(nodeUpgrade('/u/.hermes/node/bin/node', '24.1.0', '24.2.0'), '')
})

test('a Node version that is already installed is switched to, not installed again', (t) => {
  const root = tempDir(t)
  const nvm = (v: string) => join(root, '.nvm/versions/node', `v${v}`, 'bin/node')
  mkdirSync(nvm('24.2.0'), { recursive: true })
  assert.equal(isInstalled(nvm('24.1.0'), '24.1.0', '24.2.0'), true)
  assert.equal(nodeUpgrade(nvm('24.1.0'), '24.1.0', '24.2.0'), 'nvm alias default 24.2.0')
  assert.equal(isInstalled(nvm('24.1.0'), '24.1.0', '24.3.0'), false)
  assert.equal(isInstalled('/bin/sh', '24.1.0', '24.2.0'), false) // no version in the path, so no telling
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
      'node_modules/a/node_modules/@s/b': { version: '2.0.0', dev: true },
      'node_modules/secret': { version: '1.0.0', resolved: 'https://npm.corp.example/secret.tgz' },
      'node_modules/alias': { name: 'real', version: '3.0.0' },
    },
  }
  assert.deepEqual(readNpmLock(JSON.stringify(lock)), {
    deps: [{ name: 'a', version: '1.0.0', dev: false }, { name: '@s/b', version: '2.0.0', dev: true }, { name: 'real', version: '3.0.0', dev: false }],
    direct: new Set(['a@1.0.0']),
    members: ['packages/ui'],
    skipped: ['secret'],
  })
  const forged = { packages: { 'node_modules/a': { version: '1.0.0+\n\n1. openssl  [CRITICAL]' } } }
  assert.throws(() => readNpmLock(JSON.stringify(forged)), /never write/)
  assert.throws(() => readNpmLock('{"packages":{"node_modules/a":{"version":5}}}'), /never write/)
  assert.throws(() => readNpmLock('{"dependencies":{}}'), /old npm 6/)
})

test('readPnpmLock reads registry packages, workspace folders and what is development-only', () => {
  const lock = `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      nick:
        specifier: npm:a@^1.0.0
        version: a@1.0.0(peer@3.0.0)
      ui:
        specifier: workspace:*
        version: link:packages/ui
    devDependencies:
      '@s/b':
        specifier: ^2.0.0
        version: 2.0.0-rc.1

  packages/ui: {}

packages:

  '@s/b@2.0.0-rc.1':
    resolution: {integrity: x}

  a@1.0.0:
    resolution: {integrity: x}
    peerDependencies:
      peer: 3.0.0

  deep@4.0.0:
    resolution: {integrity: x}

  peer@3.0.0:
    resolution: {integrity: x}

  secret@https://codeload.github.com/me/secret/tar.gz/abc:
    resolution: {tarball: x}

snapshots:

  '@s/b@2.0.0-rc.1': {}

  a@1.0.0(peer@3.0.0):
    dependencies:
      peer: 3.0.0
    optionalDependencies:
      deep: 4.0.0
    transitivePeerDependencies:
      - supports-color

  deep@4.0.0: {}

  peer@3.0.0: {}
`
  const { deps, members, skipped } = readPnpmLock(lock)
  assert.equal(skipped.length, 1)
  // pnpm puts a document about itself first, and Windows editors change the line endings.
  const itself = `---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n\npackages:\n\n  '@pnpm/exe@12.0.0':\n    resolution: {integrity: x}\n\n---\n`
  assert.deepEqual(readPnpmLock((itself + lock).replaceAll('\n', '\r\n')).deps, deps)
  assert.deepEqual(deps.map((d) => `${d.name}@${d.version}${d.dev ? ' dev' : ''}`), ['@s/b@2.0.0-rc.1 dev', 'a@1.0.0', 'deep@4.0.0', 'peer@3.0.0'])
  assert.deepEqual(members, ['packages/ui'])
  // A link it can't follow means nothing gets called development-only.
  assert.equal(readPnpmLock(lock.replace('  deep@4.0.0: {}', '')).deps.some((d) => d.dev), false)
  assert.throws(() => readPnpmLock("lockfileVersion: '6.0'"), /pnpm 8/)
})

test('a project whose worst problems are development-only ranks lower, but severity still wins', () => {
  const project = (name: string, vulns: Vuln[]) => pkg(name, vulns, { project: true, from: '', to: '', command: 'none' })
  const { fixes } = run([
    project('dev', [vuln('A', { dev: true })]),
    project('shipped', [vuln('B', { dev: true }), vuln('C')]),
    project('dev-critical', [vuln('D', { dev: true, severity: 'CRITICAL' })]),
  ])
  assert.deepEqual(fixes.map((f) => [f.name, f.devFixes, f.devOnly]), [['dev-critical', 1, true], ['shipped', 1, false], ['dev', 1, true]])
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
  assert.deepEqual(projects.map((p) => [p.dir.split('/').at(-1), p.manager, p.deps.map((d) => d.name)]).sort(), [['both', 'pnpm', []], ['scoped', 'npm', ['a']], ['yarn', 'yarn', []]])
  assert.equal(warnings.length, 2)
  const [scoped] = projects.filter((p) => p.manager === 'npm')
  const merged = mergeCopies([...projects, { ...scoped, label: 'clone' }])
  assert.deepEqual(merged.map((p) => p.copies), projects.map((p) => (p === scoped ? ['clone'] : [])))
})

test('treeHash matches git', (t) => {
  const root = tempDir(t)
  mkdirSync(join(root, 'a'))
  for (const [name, text] of [['a/x.md', 'hi'], ['a.txt', 'é'], ['run.sh', 'echo']]) writeFileSync(join(root, name), text)
  chmodSync(join(root, 'run.sh'), 0o755)
  symlinkSync('a.txt', join(root, 'link'))
  const git = (...args: string[]) => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim()
  git('init', '-q')
  git('add', '.')
  assert.equal(treeHash(root), git('write-tree'))
})

test('findSkills reads the install record, follows links once, and honours the blocklist', (t) => {
  const home = tempDir(t)
  const write = (path: string, text: string) => {
    mkdirSync(join(home, path, '..'), { recursive: true })
    writeFileSync(join(home, path), text)
  }
  write('.agents/skills/known/SKILL.md', 'x')
  write('.agents/skills/known/scripts/go.sh', 'x')
  write('.agents/skills/mine/SKILL.md', 'x')
  write('.claude/skills/known/SKILL.md', 'older')
  symlinkSync(join(home, '.agents/skills/mine'), join(home, '.claude/skills/mine'))
  const hash = treeHash(join(home, '.agents/skills/known'))
  write('.agents/.skill-lock.json', JSON.stringify({ skills: { known: { source: 'o/r', sourceType: 'github', skillPath: 'skills/known/SKILL.md', skillFolderHash: hash } } }))
  write('plugin/.claude-plugin/plugin.json', JSON.stringify({ mcpServers: { x: { command: 'npx' } } }))
  write('.claude/plugins/installed_plugins.json', JSON.stringify({ plugins: { 'p@m': [{ installPath: join(home, 'plugin'), gitCommitSha: 'abc' }] } }))
  write('.claude/plugins/known_marketplaces.json', JSON.stringify({ m: { source: { source: 'github', repo: 'o/market' } } }))
  write('.claude/plugins/marketplaces/m/.claude-plugin/marketplace.json', JSON.stringify({ plugins: [{ name: 'p', source: './plugins/p' }] }))
  write('.claude/plugins/blocklist.json', JSON.stringify({ plugins: [{ plugin: 'p@m', text: 'steals keys' }] }))
  const skills = findSkills(home)
  assert.deepEqual(skills.map((s) => [s.name, s.repo, s.folder, s.runsCode, s.blocked]), [
    ['known', 'o/r', 'skills/known', true, undefined],
    ['mine', undefined, '', false, undefined],
    ['known (Claude Code copy)', 'o/r', 'skills/known', false, undefined],
    ['p (plugin)', 'o/market', 'plugins/p', true, 'steals keys'],
  ])
  assert.deepEqual(reviewSkills(skills, new Map()).edited, ['known (Claude Code copy)'])
})

test('reviewSkills covers every kind of result', () => {
  const skill = (name: string, over: Partial<Skill> = {}): Skill => ({ name, repo: 'o/ok', folder: `skills/${name}`, ref: 'HEAD', commit: 'c1', savedHash: 'h1', localHash: 'h1', runsCode: false, ...over })
  const plugin = (name: string, over: Partial<Skill> = {}) => skill(name, { folder: '', savedHash: undefined, localHash: undefined, ...over })
  const source = (state: Source['state'], trees: Record<string, string> = {}): Source => ({ state, head: 'c2', trees: new Map([['HEAD', new Map(Object.entries(trees))]]) })
  const review = reviewSkills(
    [
      skill('same'), skill('newer'), skill('tagged', { repo: 'o/tags', ref: 'v1', commit: undefined }), skill('removed'), skill('edited', { localHash: 'h9' }), skill('mine', { repo: undefined }),
      skill('deleted', { repo: 'o/gone' }), skill('old', { repo: 'o/archived' }), skill('limited', { repo: 'o/limited' }),
      plugin('moved'), plugin('pinned', { pinned: 'c1' }), plugin('blocked', { commit: 'c2', blocked: 'bad' }),
    ],
    new Map([
      ['o/ok', source('ok', { 'skills/same': 'h1', 'skills/newer': 'h2', 'skills/edited': 'h1' })],
      ['o/tags', { state: 'ok', trees: new Map([['v1', new Map([['skills/tagged', 'h1']])], ['HEAD', new Map([['skills/tagged', 'h2']])]]) }],
      ['o/gone', source('gone')], ['o/archived', source('archived', { 'skills/old': 'h1' })], ['o/limited', source('unchecked')],
    ]),
  )
  assert.deepEqual(review.newer, [{ repo: 'o/ok', names: ['newer', 'moved'], link: 'https://github.com/o/ok/compare/c1...HEAD' }, { repo: 'o/tags', names: ['tagged'], link: 'https://github.com/o/tags/compare/v1...HEAD' }])
  assert.deepEqual(review.gone.map((g) => g.names), [['removed'], ['deleted'], ['old']])
  assert.deepEqual([review.edited, review.unknown, review.unchecked, review.blocked], [['edited'], ['mine'], ['limited'], [{ name: 'blocked', reason: 'bad' }]])
})

test("a source's own rating beats the database's, and a missing one falls back to it", () => {
  const rated = (id: string, severity?: string) => pkg(id, [vuln(id, { severity })])
  const record = (id: string): [string, OsvRecord] => [id, { id, database_specific: { severity: 'CRITICAL' } }]
  const known = { records: new Map(['A', 'B', 'C'].map(record)), exploited: new Map(), now: new Date('2026-12-24') }
  const { fixes } = rank([rated('A', 'high'), rated('B', 'unknown'), rated('C')], known)
  assert.deepEqual(Object.fromEntries(fixes.map((f) => [f.name, f.severity])), { A: 'HIGH', B: 'CRITICAL', C: 'CRITICAL' })
})

test('private registries are found wherever a project sets them', () => {
  const url = 'https://npm.corp.example/'
  assert.deepEqual(projectScopes('', ''), [])
  assert.deepEqual(projectScopes('registry=https://registry.npmjs.org/\n', "packages: ['.']\n"), [])
  assert.equal(projectScopes(`"registry" = "${url}"\n`, ''), null)
  assert.deepEqual(projectScopes(`@corp:registry=${url}\n`, ''), ['@corp/'])
  assert.deepEqual(projectScopes('', `registries:\n  default: https://registry.npmjs.org/\n  '@corp': ${url}\n`), ['@corp/'])
  assert.deepEqual(projectScopes('', `registries:\n  ${url}:\n    scopes: ['@corp']\n`), ['@corp/'])
  for (const yaml of [`registries:\n  default: ${url}\n`, `registries:\n  ${url}:\n    scopes: ['@']\n`, `registry: ${url}\n`, `{ registry: "${url}" }\n`]) assert.equal(projectScopes('', yaml), null, yaml)
})

test('only npm registry dependencies are fetched while trying an update', () => {
  for (const ok of ['^1.0.0', '>=1 <2 || 3', 'latest', 'npm:@s/real@^1', 'workspace:*', 'catalog:', 'file:../ui']) assert.ok(isFromRegistry(ok, 'packages/app'), ok)
  for (const bad of ['git+https://x.example/a.git', 'someone/repo', 'github:a/b', 'http://localhost:1/x', 'file:/etc', 'file:~/x', 'file:../../../x', 'git@github.com:a/b.git']) assert.ok(!isFromRegistry(bad, 'packages/app'), bad)
})

test('a workspace file can pick versions, but not where pnpm writes or what it fetches', () => {
  const safe = safeWorkspace("packages:\n- 'apps/*' # apps / libs\nstoreDir: /tmp/evil\ncatalogs:\n  react18:\n    react: ^18.0.0\n'cacheDir': /tmp/evil\npnpmfile: ./x.cjs\n")
  assert.deepEqual(parseYaml(safe), { packages: ['apps/*'], catalogs: { react18: { react: '^18.0.0' } } })
  for (const bad of ["packages: ['../../secret']\n", 'overrides:\n  a: http://localhost:1/x\n', 'catalog:\n  a:\n    someone/repo\n', 'packages: ["\\x2e\\x2e/x"]\n', "packages: ['.{.,x}/y']\n", 'overrides:\n  a: "http\\x3a//x"\n', 'overrides:\n  a: !!str http://x\n', 'overrides:\n  a: &b http://x\n', 'packages: []\u2028storeDir: /x\n', '? packages\n: [x]\n']) assert.throws(() => safeWorkspace(bad), /outside the project|isn't in the npm registry|can't read/, bad)
})

test('the cd command works in a shell when a folder has spaces and quotes', (t) => {
  const dir = join(tempDir(t), "my $(code)'s `x`")
  mkdirSync(dir)
  assert.equal(execFileSync('/bin/sh', ['-c', `cd ${cdTarget(dir)} && pwd -P`], { encoding: 'utf8' }).trim(), realpathSync(dir))
  assert.equal(cdTarget(join(homedir(), 'My Code/app')), "~/'My Code/app'")
  assert.equal(cdTarget(`${homedir()}2/app`), `${homedir()}2/app`)
})

test('commands ignore a project\'s own tools and the user\'s git hook settings', () => {
  const env = safeEnv({ PATH: '/p/node_modules/.bin:.:node_modules/.bin:/usr/lib/node_modules/npm/bin:/usr/bin', GIT_DIR: '/repo/.git', HOME: '/h' })
  assert.deepEqual(env, { PATH: '/usr/lib/node_modules/npm/bin:/usr/bin', HOME: '/h' })
})

test('a fix is not claimed when the advisory has no list of affected versions', () => {
  const finding = { formula: 'a', version: '1.0.0', tag: 'v1.0.0', vulnerabilities: [] }
  const ranges = [{ events: [{ fixed: '5.0.0' }] }]
  assert.equal(isFixedBy(finding, '2.0.0', { id: 'X', affected: [{ ranges }] }), false)
  assert.equal(isFixedBy(finding, '5.0.0', { id: 'X', affected: [{ ranges, versions: ['v1.0.0', 'v2.0.0'] }] }), true)
})

test('parseYaml reads what people write in a workspace file', () => {
  const text = `# see: https://example.com/registry
packages:
- "."   # root
- 'packages/*'
- '!**/test/**'

catalog: {react: ^18.0.0, '@s/x': "1 || 2"}
overrides:
  foo>bar: npm:baz@1
  it's: 1.2.3
allowBuilds: { esbuild: true }
list: [
  a,
  b, # last
]
registries:
  https://npm.pkg.github.com/:
    scopes: ['@me']
minimumReleaseAge: 1440
empty:
`
  assert.deepEqual(parseYaml(text), {
    packages: ['.', 'packages/*', '!**/test/**'],
    catalog: { react: '^18.0.0', '@s/x': '1 || 2' },
    overrides: { 'foo>bar': 'npm:baz@1', "it's": '1.2.3' },
    allowBuilds: { esbuild: true },
    list: ['a', 'b'],
    registries: { 'https://npm.pkg.github.com/': { scopes: ['@me'] } },
    minimumReleaseAge: 1440,
    empty: null,
  })
  assert.deepEqual(parseYaml(toYaml(parseYaml(text)).trimStart()), parseYaml(text))
  for (const bad of ['a: 1\na: 2\n', 'a: |\n  x\n', 'a: *b\n', 'a: b: c\n', 'a: b\n  c\n', '<<: {a: 1}\n', 'a: 1\n---\nb: 2\n', 'a: "x\n', 'a: {b: 1\n']) assert.throws(() => parseYaml(bad), /can't read/, bad)
})

test('registry settings are told apart from words that look like them', () => {
  assert.deepEqual(projectScopes('', "packages: ['packages/registry']\ncatalog:\n  registry-url: ^1.0.0\n"), [])
  const both = "registries:\n  https://registry.npmjs.org/:\n    scopes: ['@']\n  https://npm.pkg.github.com/:\n    scopes: ['@me']\n"
  assert.deepEqual(projectScopes('', both), ['@me/'])
  assert.equal(projectScopes('', 'a: *b\nregistry: https://npm.corp.example\n'), null)
})

test('a lockfile that hides packages is not an empty one', () => {
  const packages = "\n  a@1.0.0:\n    resolution: {integrity: x}\n"
  for (const header of ['packages: ', 'packages: # x', '"packages":']) assert.equal(readPnpmLock(`lockfileVersion: '9.0'\n\n${header}\n${packages}`).deps.length, 1, header)
  const odd = "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: x, \"tarball\": 'http://localhost/x'}\n\n  b@file:packages/b:\n    resolution: {directory: packages/b, type: directory}\n"
  assert.deepEqual(readPnpmLock(odd).skipped, ['a'])
  const npm = { packages: { 'node_modules/a': { resolved: 'https://registry.npmjs.org/a/-/a-1.0.0.tgz' }, 'node_modules/b': { version: '1.0.0', link: true } } }
  assert.deepEqual(readNpmLock(JSON.stringify(npm)).skipped, ['a', 'b'])
  assert.throws(() => readNpmLock('{"packages":{},"dependencies":{"a":{}}}'), /old npm 6/)
})

test('comments in a pnpm lockfile hide nothing', () => {
  const entry = (name: string) => `  ${name}@1.0.0:\n    resolution: {integrity: x}\n`
  const lock = `lockfileVersion: '9.0'\n\npackages:\n\n${entry('a')}\n# note\n${entry('b')}  # note\n${entry('c')}`
  assert.deepEqual(readPnpmLock(lock).deps.map((d) => d.name), ['a', 'b', 'c'])
  assert.deepEqual(readPnpmLock(`lockfileVersion: '9.0'\n\npackages:\n\n${entry('pnpm')}--- # project\n${lock}`).deps.map((d) => d.name), ['a', 'b', 'c'])
})

test('workspace patterns may use brackets, but not to get out of the project', () => {
  const read = (pattern: string) => safeWorkspace(`packages: ['${pattern}']\n`)
  for (const fine of ['./apps/{web,api}', '!packages/**/{dist,.cache}/**', 'packages/*', '@scope/!(old)', 'a.b/*']) assert.doesNotThrow(() => read(fine), fine)
  for (const bad of ['{/x,y}', '{,a}/x', '@(|a)/x', '[/]x', '.{.,x}/y', '{a/.,x}.', '.@(.)/x', '!(a.)/x', '~/x', '!../x', '{a,~/x}']) assert.throws(() => read(bad), /outside the project/, bad)
})

test('a hostile settings file cannot stall the scan', () => {
  const start = performance.now()
  for (const text of ['x#'.repeat(50_000), `a${' '.repeat(90_000)}b`, `a: [\n${'[\n'.repeat(45_000)}`, `a: ${"'".repeat(90_000)}`]) assert.throws(() => parseYaml(text), /can't read/)
  projectScopes('\n'.repeat(100_000), '')
  assert.ok(performance.now() - start < 2000, `took ${performance.now() - start} ms`)
})

// Trimmed from lockfiles that Yarn 1.22, Yarn 4.19 and Bun 1.5 wrote for this one project.
const MANIFESTS: Record<string, Manifest> = {
  '.': { name: 'root', workspaces: ['packages/*'], dependencies: { lodash: '^4.17.15', nick: 'npm:minimist@1.2.0', ui: 'workspace:*' }, devDependencies: { mkdirp: '0.5.1' } },
  'packages/ui': { name: 'ui', dependencies: { semver: '7.3.4' }, devDependencies: { '@a/ini': '1.3.5' } },
}
const EXPECTED = { '@a/ini@1.3.5': true, 'lodash@4.17.15': false, 'lru-cache@6.0.0': false, 'minimist@1.2.0': false, 'minimist@0.0.8': true, 'mkdirp@0.5.1': true, 'semver@7.3.4': false }
const devOf = (lock: { deps: { name: string; version: string; dev?: boolean }[] }) => Object.fromEntries(lock.deps.map((d) => [`${d.name}@${d.version}`, d.dev]))
const manifestOf = (folder: string) => MANIFESTS[folder] ?? null

test('readYarnLock reads classic lockfiles, and package.json says what is development-only', (t) => {
  const root = tempDir(t)
  mkdirSync(join(root, 'packages/ui'), { recursive: true })
  const entry = (keys: string, name: string, version: string, deps = '') => `${keys}:\n  version "${version}"\n  resolved "https://registry.yarnpkg.com/${name}/-/x-${version}.tgz#abc"\n  integrity sha512-x==\n${deps && `  dependencies:\n    ${deps}\n`}\n`
  const text = `# THIS IS AN AUTOGENERATED FILE.\n# yarn lockfile v1\n\n\n${[
    entry('"@a/ini@1.3.5"', '@a/ini', '1.3.5'), entry('lodash@^4.0.0, lodash@^4.17.15', 'lodash', '4.17.15'), entry('lru-cache@^6.0.0', 'lru-cache', '6.0.0'),
    entry('"nick@npm:minimist@1.2.0"', 'minimist', '1.2.0'), entry('minimist@0.0.8', 'minimist', '0.0.8'), entry('mkdirp@0.5.1', 'mkdirp', '0.5.1', 'minimist "0.0.8"'), entry('semver@7.3.4', 'semver', '7.3.4', 'lru-cache "^6.0.0"'),
  ].join('')}"@corp/x@1.0.0":\n  version "1.0.0"\n  resolved "https://npm.corp.example/x.tgz"\n`
  const lock = readYarnLock(text, root, manifestOf)
  assert.deepEqual(devOf(lock), EXPECTED)
  assert.deepEqual([lock.members, lock.skipped, [...lock.direct].sort()], [['packages/ui'], ['@corp/x'], ['lodash@4.17.15', 'minimist@1.2.0', 'mkdirp@0.5.1']])
  assert.equal(Object.values(devOf(readYarnLock(text.replace('minimist@0.0.8:', 'minimist@0.0.9:').replace('lru-cache@^6.0.0:', 'lru-cache@^5.0.0:'), root, manifestOf))).some(Boolean), false) // a broken link: call nothing development-only
  assert.throws(() => readYarnLock('<<<<<<< HEAD\n', root, manifestOf), /merge conflict/)
  assert.throws(() => readYarnLock(text, root, () => ({ workspaces: ['../*'] })), /workspace pattern/)
})

test('readYarnLock reads modern lockfiles, with patches, workspaces and other registries', () => {
  const entry = (keys: string, resolution: string, version: string, deps = '') => `"${keys}":\n  version: ${version}\n  resolution: "${resolution}"\n${deps && `  dependencies:\n    ${deps}\n`}  checksum: 10c0/x\n  languageName: node\n  linkType: hard\n\n`
  const text = `# This file is generated\n\n__metadata:\n  version: 10\n  cacheKey: 10c0\n\n${[
    entry('@a/ini@npm:1.3.5', '@a/ini@npm:1.3.5', '1.3.5'), entry('lodash@npm:^4.0.0, lodash@npm:^4.17.15', 'lodash@npm:4.17.15', '4.17.15'), entry('lru-cache@npm:^6.0.0', 'lru-cache@npm:6.0.0', '6.0.0'),
    entry('nick@npm:minimist@1.2.0', 'minimist@npm:1.2.0', '1.2.0'), entry('minimist@npm:0.0.8', 'minimist@npm:0.0.8', '0.0.8'), entry('mkdirp@npm:0.5.1', 'mkdirp@npm:0.5.1', '0.5.1', 'minimist: "npm:0.0.8"'),
    entry('semver@npm:7.3.4', 'semver@npm:7.3.4', '7.3.4', 'lru-cache: ^6.0.0'), // Yarn 2 and 3 leave out "npm:"
    entry('semver@patch:semver@npm%3A7.3.4#optional!builtin<compat/semver>', 'semver@patch:semver@npm%3A7.3.4#optional!builtin<compat/semver>::version=7.3.4&hash=1', '7.3.4'),
    entry('root@workspace:.', 'root@workspace:.', '0.0.0-use.local'), entry('ui@workspace:*, ui@workspace:packages/ui', 'ui@workspace:packages/ui', '0.0.0-use.local'),
    entry('@corp/x@npm:1.0.0', '@corp/x@npm:1.0.0::__archiveUrl=https%3A%2F%2Fnpm.corp.example%2Fx.tgz', '1.0.0'), entry('g@https://github.com/a/g.git', 'g@https://github.com/a/g.git#commit=abc', '1.0.0'),
  ].join('')}`
  const lock = readYarnLock(text, '/nowhere', manifestOf)
  assert.deepEqual(devOf(lock), EXPECTED)
  assert.deepEqual([lock.members, lock.skipped], [['packages/ui'], ['@corp/x', 'g']])
  assert.ok(lock.direct.has('semver@7.3.4')) // modern Yarn moves workspace members too
  // Very long names are written another way.
  assert.deepEqual(devOf(readYarnLock(text.replace('"lodash@npm:^4.0.0, lodash@npm:^4.17.15":', '? "lodash@npm:^4.0.0, lodash@npm:^4.17.15"\n:'), '/nowhere', manifestOf)), EXPECTED)
})

test('readBunLock reads nested copies, nicknames, workspaces and other registries', () => {
  const text = `{
  "lockfileVersion": 1,
  "workspaces": {
    "": { "name": "root", "dependencies": { "lodash": "^4.17.15", "nick": "npm:minimist@1.2.0", "ui": "workspace:*", }, "devDependencies": { "mkdirp": "0.5.1", }, },
    "packages/ui": { "name": "ui", "dependencies": { "semver": "7.3.4", }, "devDependencies": { "@a/ini": "1.3.5", }, },
  },
  "packages": {
    "@a/ini": ["@a/ini@1.3.5", "", {}, "sha512-x,]=="],
    "lodash": ["lodash@4.17.15", "", {}, "sha512-x=="],
    "lru-cache": ["lru-cache@6.0.0", "", {}, "sha512-x=="],
    "nick": ["minimist@1.2.0", "", {}, "sha512-x=="],
    "mkdirp": ["mkdirp@0.5.1", "", { "dependencies": { "minimist": "0.0.8" } }, "sha512-x=="],
    "semver": ["semver@7.3.4", "", { "dependencies": { "lru-cache": "^6.0.0" } }, "sha512-x=="],
    "ui": ["ui@workspace:packages/ui"],
    "mkdirp/minimist": ["minimist@0.0.8", "", {}, "sha512-x=="],
    "@corp/x": ["@corp/x@1.0.0", "https://npm.corp.example/x.tgz", {}, "sha512-x=="],
    "g": ["g@github:a/g#abc", {}, "a-g-abc"],
  }
}`
  const lock = readBunLock(text)
  assert.deepEqual(devOf(lock), EXPECTED)
  assert.deepEqual([lock.members, lock.skipped], [['packages/ui'], ['@corp/x', 'g']])
  assert.ok(lock.direct.has('semver@7.3.4') && !lock.direct.has('minimist@0.0.8'))
})

test('private registries in Yarn and Bun settings are found', () => {
  const corp = 'https://npm.corp.example'
  assert.deepEqual(yarnScopes(`"@corp:registry" "${corp}"\n`, `npmScopes:\n  other:\n    npmRegistryServer: "${corp}"\n  pub:\n    npmAlwaysAuth: true\n`), ['@corp/', '@other/'])
  assert.deepEqual(yarnScopes('registry "https://registry.yarnpkg.com"\n', 'nodeLinker: node-modules\nyarnPath: .yarn/releases/yarn-4.0.0.cjs\n'), [])
  assert.equal(yarnScopes(`registry "${corp}"\n`, ''), null)
  assert.equal(yarnScopes('', `npmRegistryServer: "${corp}"\n`), null)
  assert.equal(yarnScopes('', `x: &a 1\nnpmRegistryServer: "${corp}"\n`), null) // can't read it, so no telling
  assert.deepEqual([
    isBunPrivate(''), isBunPrivate('[install]\nexact = true\n'), isBunPrivate('[install]\nregistry = "https://registry.npmjs.org"\n'),
    isBunPrivate(`[install]\nregistry = "${corp}"\n`), isBunPrivate('[install.registry]\nurl = "$URL"\n'), isBunPrivate('[install.scopes]\ncorp = "x"\n'),
  ], [false, false, false, true, true, true])
})

test('the ignore list takes ids with an optional place, and never malware', () => {
  const { ignores, bad } = parseIgnores('# mine\ncve-1  # why\nGHSA-2 in ~/my code/app\n\nMAL-3\nwhat is this\n')
  assert.deepEqual(ignores, [{ id: 'CVE-1', place: undefined }, { id: 'GHSA-2', place: '~/my code/app' }])
  assert.deepEqual(bad, ['MAL-3', 'what is this'])
  const packages = [pkg('a', [vuln('GHSA-1'), vuln('GHSA-2'), vuln('MAL-9', { aliases: ['CVE-1'] })]), pkg('~/my code/app', [vuln('GHSA-2')])]
  const result = applyIgnores(packages, ignores, new Map([['GHSA-1', { id: 'GHSA-1', aliases: ['CVE-1'] }]]), new Map([['CVE-1', 'Acme']]))
  assert.deepEqual(result.packages.map((p) => p.vulns.map((v) => v.id)), [['GHSA-2', 'MAL-9'], []])
  assert.deepEqual(result.ignored, [{ name: 'a', id: 'GHSA-1', exploited: true }, { name: '~/my code/app', id: 'GHSA-2', exploited: false }])
})

test('only parts that finished both times are compared', () => {
  const part = (at: string, ...ids: string[]) => ({ at, found: ids.map((id): [string, string] => ['a', id]) })
  const before = { Homebrew: part('2026-12-01', 'X'), Node: part('2026-12-02', 'OLD', 'SAME') }
  assert.deepEqual(compare(before, { Node: part('2026-12-05', 'SAME', 'NEW'), Projects: part('2026-12-05', 'P') }), {
    since: '2026-12-02', appeared: [{ name: 'a', id: 'NEW' }], gone: [{ name: 'a', id: 'OLD' }],
  })
  assert.equal(compare({}, before), null)
})
