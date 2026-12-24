import { execFile } from 'node:child_process'
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join, normalize, resolve } from 'node:path'
import { promisify } from 'node:util'
import { privateScopes, vulnsIn, type Dep } from './node.ts'
import { isMajorJump, type Package } from './rank.ts'

const run = promisify(execFile)

type Manager = 'npm' | 'pnpm'
type Project = { dir: string; label: string; manager: Manager; deps: Dep[]; members: string[]; ownRegistry: boolean; lock: string; /** other folders with the very same lockfile */ copies: string[] }
type Manifest = { packageManager?: string; devEngines?: unknown; dependencies?: object; devDependencies?: object; optionalDependencies?: object }
type NpmLock = { packages?: Record<string, { name?: string; version?: string; resolved?: string; link?: boolean; dev?: boolean }> }
type Lock = { deps: Dep[]; /** workspace folders, relative to the lockfile */ members: string[] }

const LOCKS = { npm: 'package-lock.json', pnpm: 'pnpm-lock.yaml' } as const

/** Public packages in a package-lock.json. Ones from another registry, git or disk are left out. */
export function readNpmLock(text: string): Lock {
  const { packages } = JSON.parse(text) as NpmLock
  if (!packages) throw new Error('its package-lock.json is in the old npm 6 format; run "npm install" with a newer npm')
  const deps = Object.entries(packages).flatMap(([path, p]) => {
    const name = p.name ?? path.split('node_modules/').at(-1)!
    const isPublic = !p.resolved || p.resolved.startsWith('https://registry.npmjs.org/')
    return path.includes('node_modules/') && !p.link && p.version && isPublic ? [{ name, version: p.version, dev: p.dev === true }] : []
  })
  return { deps, members: Object.keys(packages).filter((path) => path && !path.includes('node_modules/')) }
}

/** Follows shipped dependencies through the lockfile. Null when a link can't be followed, so nothing is called development-only by mistake. */
function shippedInPnpm(importers: string, snapshots: string): Set<string> | null {
  const graph = new Map<string, string[]>()
  const roots: string[] = []
  const unquote = (s: string) => s.replace(/^'(.*)'$/, '$1')
  // A version is "1.2.3(peer@1)", or "real-name@1.2.3" for an alias.
  const target = (name: string, version: string) => (/^@?[^@(]+@/.test(version) ? version : `${name}@${version}`)
  const isLocal = (version: string) => /^(link|file|workspace):/.test(version)

  let group = ''
  let name = ''
  for (const line of importers.split('\n')) {
    const heading = /^ {4}(\w+):$/.exec(line)
    if (heading) group = heading[1]
    const dep = /^ {6}(\S+):$/.exec(line)
    if (dep) name = unquote(dep[1])
    const version = /^ {8}version: (.+)$/.exec(line)
    if (version && group !== 'devDependencies' && !isLocal(unquote(version[1]))) roots.push(target(name, unquote(version[1])))
  }
  let deps: string[] = []
  for (const line of snapshots.split('\n')) {
    const entry = /^ {2}(\S.*?):( \{\})?$/.exec(line)
    if (entry) graph.set(unquote(entry[1]), (deps = []))
    const heading = /^ {4}(\w+):/.exec(line)
    if (heading) group = heading[1]
    const dep = /^ {6}(\S+): (.+)$/.exec(line)
    if (dep && /^(optionalD|d)ependencies$/.test(group) && !isLocal(unquote(dep[2]))) deps.push(target(unquote(dep[1]), unquote(dep[2])))
  }
  const seen = new Set<string>()
  const queue = [...roots]
  for (let key = queue.pop(); key; key = queue.pop()) {
    if (seen.has(key)) continue
    const next = graph.get(key)
    if (!next) return null
    seen.add(key)
    queue.push(...next)
  }
  return new Set([...seen].map((key) => key.split('(')[0]))
}

/** Public packages in a pnpm-lock.yaml, from the keys of its `packages:` section. */
export function readPnpmLock(text: string): Lock {
  const version = /^lockfileVersion: '?(\d+)/m.exec(text)?.[1]
  if (!version || Number(version) < 9) throw new Error('its pnpm-lock.yaml is from pnpm 8 or older; run "pnpm install" with a newer pnpm')
  const section = (name: string) => text.split(new RegExp(`^${name}:$`, 'm'))[1]?.split(/^\S/m)[0] ?? ''
  // Versions that aren't plain semver are git, tarball or local dependencies.
  const importers = section('importers')
  const shipped = shippedInPnpm(importers, section('snapshots'))
  const deps = [...section('packages').matchAll(/^ {2}'?(@?[^@'\s]+)@(\d+\.\d+\.\d+[^:'(\s]*)'?:$/gm)].map(([, name, version]) => ({
    name,
    version,
    dev: shipped !== null && !shipped.has(`${name}@${version}`),
  }))
  const members = [...importers.matchAll(/^ {2}'?([^'\s][^':]*)'?:/gm)].map(([, path]) => path).filter((path) => path !== '.')
  return { deps, members }
}

export function findProjects(root: string): { projects: Project[]; warnings: string[] } {
  const projects: Project[] = []
  const warnings: string[] = []
  const visit = (dir: string) => {
    const entries = readdirSync(dir, { withFileTypes: true })
    const has = (name: string) => entries.some((e) => e.name === name && e.isFile())
    const label = dir.replace(homedir(), '~')
    if (has('package.json')) {
      try {
        const { packageManager } = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')) as Manifest
        const found = (['npm', 'pnpm'] as const).filter((m) => has(LOCKS[m]))
        const declared = found.filter((m) => packageManager?.startsWith(`${m}@`))
        const used = declared.length ? declared : found
        for (const m of found.filter((m) => !used.includes(m))) {
          warnings.push(`${label} has a leftover ${LOCKS[m]}: its package.json says it uses ${used[0]}. Ignored it.`)
        }
        if (found.length === 0 && ['yarn.lock', 'bun.lock', 'bun.lockb'].some(has)) warnings.push(`${label} was NOT checked: fixfirst can't read Yarn or Bun lockfiles yet`)
        const npmrc = has('.npmrc') ? readFileSync(join(dir, '.npmrc'), 'utf8') : ''
        const registry = /^\s*registry\s*=\s*(\S+)/m.exec(npmrc)?.[1]
        if (found.length && registry && !registry.startsWith('https://registry.npmjs.org')) {
          warnings.push(`${label} was NOT checked: it uses a private registry, so its package names shouldn't be sent out`)
        } else {
          const scopes = [...npmrc.matchAll(/^\s*(@[^:\s]+):registry\s*=/gm)].map(([, scope]) => `${scope}/`)
          for (const manager of used) {
            const lock = readFileSync(join(dir, LOCKS[manager]), 'utf8')
            const { deps, members } = { npm: readNpmLock, pnpm: readPnpmLock }[manager](lock)
            projects.push({
              dir,
              label: used.length > 1 ? `${label} (${manager})` : label,
              manager,
              deps: deps.filter((d) => !scopes.some((s) => d.name.startsWith(s))),
              members,
              ownRegistry: scopes.length > 0,
              lock,
              copies: [],
            })
          }
        }
      } catch (error) {
        warnings.push(`${label} was NOT checked: ${(error as Error).message}`)
      }
    }
    for (const e of entries) {
      if (e.isDirectory() && e.name !== 'node_modules' && !e.name.startsWith('.')) {
        try {
          visit(join(dir, e.name))
        } catch (error) {
          warnings.push(`${label}/${e.name} was NOT checked: ${(error as Error).message}`)
        }
      }
    }
  }
  visit(resolve(root))
  return { projects, warnings }
}

/** Clones and worktrees of one project would otherwise fill the list with the same fix. */
export function mergeCopies(projects: Project[]): Project[] {
  const byLock = Map.groupBy(projects, (p) => `${p.manager}\n${p.lock}`)
  return [...byLock.values()].map(([first, ...rest]) => ({ ...first, copies: rest.map((p) => p.label) }))
}

/** Newest stable version that shouldn't break anything, or null when there is nothing newer. */
export function safeBump(current: string, versions: string[]): string | null {
  const newer = (a: string, b: string) => a.localeCompare(b, 'en', { numeric: true })
  const best = versions.filter((v) => /^\d+\.\d+\.\d+$/.test(v) && !isMajorJump(current, v)).toSorted(newer).at(-1)
  return best && newer(best, current) > 0 ? best : null
}

const shellQuote = (s: string) => (/^[\w@%+=:,./~-]+$/.test(s) ? s : `'${s.replaceAll("'", `'\\''`)}'`)

/** Runs the suggested commands on a temporary copy, so what we claim they fix is what they fix. */
async function tryUpdate(project: Project): Promise<{ deps: Dep[]; commands: string[] }> {
  const { dir, manager, members } = project
  const temp = realpathSync(mkdtempSync(join(tmpdir(), 'fixfirst-')))
  try {
    const direct = new Map<string, string>()
    for (const member of ['.', ...members]) {
      // The lockfile may come from a stranger: don't let it point outside the copy.
      if (normalize(member).startsWith('..') || member.startsWith('/')) throw new Error(`workspace folder ${member} is outside the project`)
      const manifest = JSON.parse(readFileSync(join(dir, member, 'package.json'), 'utf8')) as Manifest
      for (const group of [manifest.dependencies, manifest.devDependencies, manifest.optionalDependencies]) {
        for (const name of Object.keys(group ?? {})) if (manager === 'pnpm' || member === '.') direct.set(name, member)
      }
      // Without these, the project can't make us download and run its own choice of package manager.
      delete manifest.packageManager
      delete manifest.devEngines
      mkdirSync(join(temp, member), { recursive: true })
      writeFileSync(join(temp, member, 'package.json'), JSON.stringify(manifest))
    }
    // .npmrc and .pnpmfile.cjs stay behind on purpose: both can make the package manager run code.
    copyFileSync(join(dir, LOCKS[manager]), join(temp, LOCKS[manager]))
    const isWorkspace = manager === 'pnpm' && existsSync(join(dir, 'pnpm-workspace.yaml'))
    if (isWorkspace) copyFileSync(join(dir, 'pnpm-workspace.yaml'), join(temp, 'pnpm-workspace.yaml'))

    const flags = manager === 'npm' ? ['--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund'] : ['--lockfile-only', '--ignore-scripts', '--ignore-pnpmfile']
    const read = () => ({ npm: readNpmLock, pnpm: readPnpmLock })[manager](readFileSync(join(temp, LOCKS[manager]), 'utf8')).deps
    const attempt = async (args: string[]) => {
      await run(manager, [...args, ...flags], { cwd: temp, timeout: 180_000, maxBuffer: 64 * 1024 * 1024 })
      return `${manager} ${args.join(' ')}`
    }
    const update = isWorkspace ? ['-r', 'update'] : ['update']
    const commands = [await attempt(update)]
    let deps = read()

    // Pinned direct dependencies don't move with "update", so ask for those by version.
    const [left] = await vulnsIn([deps])
    const stuck = new Map([...left.values()].filter((d) => direct.has(d.name)).map((d) => [d.name, d.version]))
    const bumps: string[] = []
    for (const [name, version] of stuck) {
      const { stdout } = await run('npm', ['view', name, 'versions', '--json'], { cwd: temp, timeout: 60_000, maxBuffer: 64 * 1024 * 1024 })
      const to = safeBump(version, [JSON.parse(stdout) as string | string[]].flat())
      if (to) bumps.push(`${name}@${to}`)
    }
    if (bumps.length > 0) {
      try {
        commands.push(await attempt([...(manager === 'npm' ? ['install'] : update), ...bumps]))
        deps = read()
      } catch {
        // The bump conflicts with something else; what "update" alone fixes still stands.
      }
    }
    return { deps, commands }
  } finally {
    rmSync(temp, { recursive: true, force: true })
  }
}

export async function scanProjects(roots: string[], progress = (_: string) => {}): Promise<{ packages: Package[]; warnings: string[]; projects: number }> {
  const found = roots.map(findProjects)
  const warnings = found.flatMap((f) => f.warnings)
  const all = [...new Map(found.flatMap((f) => f.projects).map((p) => [p.label, p])).values()]
  const projects = mergeCopies(all)
  const scopes = projects.length ? await privateScopes() : []
  const isPublic = (d: Dep) => !scopes.some((s) => d.name.startsWith(s))
  for (const p of projects) p.deps = p.deps.filter(isPublic)

  const before = await vulnsIn(projects.map((p) => p.deps))
  const packages: Package[] = []
  const queue = projects.flatMap((project, i) => (before[i].size > 0 ? [{ project, vulns: before[i] }] : []))
  const total = queue.length
  progress(`Projects found: ${all.length}, ${total} with vulnerabilities. Trying updates on temporary copies...`)
  const worker = async () => {
    for (let job = queue.shift(); job; job = queue.shift()) {
      const { project, vulns } = job
      let result: { deps: Dep[]; commands: string[] } | null = null
      try {
        if (project.ownRegistry) throw new Error('it uses a private registry')
        result = await tryUpdate(project)
      } catch (error) {
        const { stderr, message } = error as Error & { stderr?: string }
        warnings.push(`Couldn't work out what updating ${project.label} would fix: ${/ERESOLVE/.test(stderr ?? '') ? 'npm says its dependencies conflict with each other' : (stderr?.trim() || message).split('\n')[0]}`)
      }
      const after = result ? (await vulnsIn([result.deps.filter(isPublic)]))[0] : null
      packages.push({
        name: project.label,
        project: true,
        from: '',
        to: after && [...vulns.keys()].some((id) => !after.has(id)) ? '' : null,
        vulns: [...vulns].map(([id, d]) => {
          const still = after?.get(id)
          return { id, inside: still ? `${still.name} ${still.version}` : `${d.name} ${d.version}`, fixed: after !== null && !still, dev: d.dev }
        }),
        command: 'none',
        requested: true,
        usedBy: [],
        upgrade: result ? [`cd ${shellQuote(project.dir.replace(homedir(), '~'))}`, ...result.commands].join(' && ') : '',
        notes: [
          'commit first and run your tests afterwards, because this updates every dependency within your version ranges',
          ...(project.copies.length ? [`the same lockfile is in ${project.copies.join(', ')}, so repeat it there`] : []),
        ],
      })
      progress(`Tried ${packages.length} of ${total} projects`)
    }
  }
  await Promise.all(Array.from({ length: 3 }, worker))
  return { packages, warnings, projects: all.length }
}
