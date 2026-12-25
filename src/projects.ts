import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { dirname, join, normalize, resolve } from 'node:path'
import { isPackage, malwareIn, newIn, npmRegistries, pnpmRegistries, PRIVATE_DEFAULT, vulnsIn, type Dep } from './node.ts'
import { isMajorJump, type Package } from './rank.ts'
import { clean, isLookupFailure, isPnpmMissing, isPublicRegistry, run, tilde } from './run.ts'
import { parseYaml, toYaml, type Yaml } from './yaml.ts'

type Manager = 'npm' | 'pnpm'
type Project = { dir: string; label: string; manager: Manager; deps: Dep[]; members: string[]; skipped: string[]; ownRegistry: boolean; lock: string; /** other folders with the very same lockfile */ copies: string[] }
type Manifest = Record<string, unknown> & { packageManager?: string; dependencies?: object; devDependencies?: object; optionalDependencies?: object }
type NpmLock = { dependencies?: object; packages?: Record<string, { name?: string; version?: string; resolved?: string; link?: boolean; dev?: boolean }> }
type Lock = {
  deps: Dep[]
  /** "name@version" of what the project itself asks for, as opposed to what its packages bring in */
  direct: Set<string>
  /** workspace folders, relative to the lockfile */
  members: string[]
  /** names of packages that don't come from the public npm registry */
  skipped: string[]
}

const LOCKS = { npm: 'package-lock.json', pnpm: 'pnpm-lock.yaml' } as const

function checked(name: string, version: string, dev: boolean): Dep {
  if (!isPackage(name, version)) throw new Error('its lockfile has a package name or version that npm would never write')
  return { name, version, dev }
}

/** Public packages in a package-lock.json, and the names of the ones from another registry, git or disk. */
export function readNpmLock(text: string): Lock {
  const { packages, dependencies } = JSON.parse(text) as NpmLock
  if (!packages || (Object.keys(packages).length === 0 && dependencies)) throw new Error('its package-lock.json is in the old npm 6 format; run "npm install" with a newer npm')
  const lock: Lock = { deps: [], direct: new Set(), members: Object.keys(packages).filter((path) => path && !path.includes('node_modules/')), skipped: [] }
  for (const [path, p] of Object.entries(packages)) {
    if (!path.includes('node_modules/')) continue
    if (p.link && p.resolved && Object.hasOwn(packages, p.resolved)) continue
    const name = p.name ?? path.split('node_modules/').at(-1)!
    if (p.link || !p.version || (p.resolved && !isPublicRegistry(p.resolved))) {
      lock.skipped.push(name)
      continue
    }
    lock.deps.push(checked(name, p.version, p.dev === true))
    if (path === `node_modules/${name}`) lock.direct.add(`${name}@${p.version}`)
  }
  return lock
}

/** Follows shipped dependencies through the lockfile. Null when a link can't be followed, so nothing is called development-only by mistake. */
function walkPnpm(importers: string, snapshots: string): { shipped: Set<string> | null; direct: Set<string> } {
  const graph = new Map<string, string[]>()
  const roots: string[] = []
  const direct = new Set<string>()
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
    if (!version || isLocal(unquote(version[1]))) continue
    const key = target(name, unquote(version[1]))
    direct.add(key.split('(')[0])
    if (group !== 'devDependencies') roots.push(key)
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
    if (!next) return { shipped: null, direct }
    seen.add(key)
    queue.push(...next)
  }
  return { shipped: new Set([...seen].map((key) => key.split('(')[0])), direct }
}

/** Newer pnpm versions put a second document, about pnpm itself, before the project's own. */
const projectPart = (lock: string) => lock.replace(/\r\n?/g, '\n').replace(/^[ \t]*#.*\n?/gm, '').split(/^---(?:[ \t].*)?$/m).at(-1)!

/** Public packages in a pnpm-lock.yaml, from its `packages:` section, and the names of the rest. */
export function readPnpmLock(text: string): Lock {
  const lock = projectPart(text)
  const version = /^lockfileVersion: '?(\d+)/m.exec(lock)?.[1]
  if (!version || Number(version) < 9) throw new Error('its pnpm-lock.yaml is from pnpm 8 or older; run "pnpm install" with a newer pnpm')
  const section = (name: string) => lock.split(new RegExp(`^['"]?${name}['"]?:[ \\t]*(?:#.*)?$`, 'm'))[1]?.split(/^\S/m)[0] ?? ''
  const importers = section('importers')
  const { shipped, direct } = walkPnpm(importers, section('snapshots'))
  const members = [...importers.matchAll(/^ {2}'?([^'\s][^':]*)'?:/gm)].map(([, path]) => path).filter((path) => path !== '.')
  const result: Lock = { deps: [], direct, members, skipped: [] }
  for (const entry of section('packages').split(/^(?= {2}\S)/m).filter((e) => e.trim())) {
    const key = entry.split('\n')[0].trim().replace(/:$/, '').replace(/^'(.*)'$/, '$1')
    // Only the shapes pnpm writes for the npm registry count. Whatever else is there, we can't vouch for.
    const [, integrity, tarball] = /^ {4}resolution: \{integrity: ([\w+/=-]+)(?:, tarball: ([^\s,'"}\\]+))?\}$/m.exec(entry) ?? []
    const folder = /^ {4}resolution: \{directory: ([^\s,'"}\\]+), type: directory\}$/m.exec(entry)?.[1]
    if (folder && !isOutside(folder)) continue // the project's own code
    const [, name, version] = /^(@?[^@\s]+)@(\d+\.\d+\.\d+[^:(\s]*)$/.exec(key) ?? []
    // Versions that aren't plain semver are git, tarball or local dependencies.
    if (!name || !integrity || (tarball && !isPublicRegistry(tarball))) result.skipped.push(name ?? key)
    else result.deps.push(checked(name, version, shipped !== null && !shipped.has(key)))
  }
  if (result.skipped.length === 0 && /:\/\/|\\|!!/.test(importers)) result.skipped.push('a dependency')
  return result
}

/** Private scopes set in the project's own files. Null when its default registry is private, or there's no telling. */
export function projectScopes(npmrc: string, workspace: string): string[] | null {
  const scopes: string[] = []
  let isPrivate = false
  const add = (scope: string, url: unknown) => {
    if (isPublicRegistry(url)) return
    if (/^@[^@/:\s]+$/.test(scope)) scopes.push(`${scope}/`)
    else isPrivate = true
  }
  for (const [, key, url] of npmrc.matchAll(/^[^\S\r\n]*["']?(@[^:\s"']+:registry|registry)["']?[^\S\r\n]*=[^\S\r\n]*["']?([^\s"']*)/gm)) add(key.split(':')[0], url)

  let settings: Yaml
  try {
    settings = parseYaml(workspace)
  } catch {
    return isPrivate || /registr|\\/i.test(workspace) ? null : scopes
  }
  for (const [key, value] of Object.entries(settings ?? {}).filter(([key]) => /registr/i.test(key))) {
    if (value === null || typeof value !== 'object') add(key, value)
    // Older versions map a scope to its address; newer ones map an address to its scopes, with "@" for the default.
    else for (const [k, v] of Object.entries(value)) {
      const listed = v && typeof v === 'object' && 'scopes' in v ? strings(v.scopes) : []
      if (v === null || typeof v !== 'object') add(k, v)
      else for (const scope of listed.length ? listed : ['']) add(scope, k)
    }
  }
  return isPrivate ? null : scopes
}

/** Settings also apply from folders above, such as a workspace's root. Your home folder's are npm's to report. */
function scopesFor(dir: string): string[] | null {
  // Follows links: a linked .npmrc still counts.
  const read = (path: string) => {
    const stats = statSync(path, { throwIfNoEntry: false })
    if (!stats?.isFile()) return ''
    if (stats.size > 100_000) throw new Error(`${tilde(path)} is too big to be a settings file`)
    return readFileSync(path, 'utf8')
  }
  const all: string[] = []
  // npm and pnpm go by the real folder, not the link you came through.
  const [start, home] = [realpathSync(dir), realpathSync(homedir())]
  for (let at = start; ; at = dirname(at)) {
    if (at === home && at !== start) return all
    const scopes = projectScopes(read(join(at, '.npmrc')), read(join(at, 'pnpm-workspace.yaml')))
    if (!scopes) return null
    all.push(...scopes)
    if (at === dirname(at)) return all
  }
}

export function findProjects(root: string): { projects: Project[]; warnings: string[]; failed: boolean } {
  const projects: Project[] = []
  const warnings: string[] = []
  const unlocked: string[] = []
  let failed = false
  /** Folders whose dependencies are in a lockfile further up. */
  const covered = new Set<string>()
  const visit = (dir: string, isCovered: boolean) => {
    const entries = readdirSync(dir, { withFileTypes: true })
    const has = (name: string) => entries.some((e) => e.name === name && e.isFile())
    const label = tilde(dir)
    const others = ['yarn.lock', 'bun.lock', 'bun.lockb', 'npm-shrinkwrap.json'].filter(has)
    const isLocked = isCovered || covered.has(dir) || others.length > 0 || has(LOCKS.npm) || has(LOCKS.pnpm)
    // Until a lockfile is read, there's no telling which folders below it covers.
    let coversAll = isCovered || others.length > 0
    if (has('package.json')) {
      try {
        const { packageManager, dependencies, devDependencies, optionalDependencies } = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')) as Manifest
        const wanted = strings([dependencies, devDependencies, optionalDependencies]).filter((spec) => !/^(workspace|file|link):/.test(spec))
        if (!isLocked && wanted.length > 0) unlocked.push(label)
        const found = (['npm', 'pnpm'] as const).filter((m) => has(LOCKS[m]))
        const declared = found.filter((m) => packageManager?.startsWith(`${m}@`))
        const used = declared.length ? declared : found
        for (const m of found.filter((m) => !used.includes(m))) {
          warnings.push(`${label} has a leftover ${LOCKS[m]}: its package.json says it uses ${used[0]}. Ignored it.`)
        }
        if (found.length === 0 && others.length > 0) warnings.push(`${label} was NOT checked: fixfirst can't read ${others[0]} yet`)
        const scopes = found.length ? scopesFor(dir) : []
        if (found.length && scopes === null) {
          coversAll = true
          warnings.push(`${label} was NOT checked: it uses a private registry, or settings fixfirst can't read, so its package names shouldn't be sent out`)
        } else if (scopes) {
          for (const manager of used) {
            const lock = readFileSync(join(dir, LOCKS[manager]), 'utf8')
            const { deps, members, skipped } = { npm: readNpmLock, pnpm: readPnpmLock }[manager](lock)
            if (wanted.length > 0 && deps.length + skipped.length === 0) throw new Error(`its ${LOCKS[manager]} lists no packages, though its package.json asks for some`)
            for (const member of members) covered.add(join(dir, member))
            projects.push({
              dir,
              label: used.length > 1 ? `${label} (${manager})` : label,
              manager,
              deps: deps.filter((d) => !scopes.some((s) => d.name.startsWith(s))),
              skipped: [...skipped, ...deps.filter((d) => scopes.some((s) => d.name.startsWith(s))).map((d) => d.name)],
              members,
              ownRegistry: scopes.length > 0,
              lock,
              copies: [],
            })
          }
        }
      } catch (error) {
        failed = true
        coversAll = true
        warnings.push(`${label} was NOT checked: ${(error as Error).message}`)
      }
    }
    for (const e of entries) {
      if (e.isDirectory() && e.name !== 'node_modules' && !e.name.startsWith('.')) {
        try {
          visit(join(dir, e.name), coversAll)
        } catch (error) {
          failed = true
          warnings.push(`${label}/${e.name} was NOT checked: ${(error as Error).message}`)
        }
      }
    }
  }
  visit(resolve(root), false)
  if (unlocked.length > 0) {
    const more = unlocked.length > 3 ? ` and ${unlocked.length - 3} more` : ''
    warnings.push(`Dependencies NOT checked, because there's no lockfile: ${unlocked.slice(0, 3).join(', ')}${more}`)
  }
  return { projects, warnings, failed }
}

/** Clones and worktrees of one project would otherwise fill the list with the same fix. */
export function mergeCopies(projects: Project[]): Project[] {
  const byLock = Map.groupBy(projects, (p) => `${p.manager}\n${p.ownRegistry}\n${p.lock}`)
  return [...byLock.values()].map(([first, ...rest]) => ({ ...first, copies: rest.map((p) => p.label) }))
}

/** Newest stable version that shouldn't break anything, or null when there is nothing newer. */
export function safeBump(current: string, versions: string[]): string | null {
  const newer = (a: string, b: string) => a.localeCompare(b, 'en', { numeric: true })
  const best = versions.filter((v) => /^\d+\.\d+\.\d+$/.test(v) && !isMajorJump(current, v)).toSorted(newer).at(-1)
  return best && newer(best, current) > 0 ? best : null
}

const shellQuote = (s: string) => (/^[\w@%+=:,./~-]+$/.test(s) ? s : `'${s.replaceAll("'", `'\\''`)}'`)

/** The `cd` target. Shells don't expand ~ inside quotes, so it stays outside them. */
export function cdTarget(dir: string): string {
  const short = tilde(dir)
  return short.startsWith('~/') ? `~/${shellQuote(short.slice(2))}` : short === '~' ? short : shellQuote(short)
}

// Settings that change which versions get picked. The rest can choose where pnpm writes or what it runs, so they stay behind.
const PNPM_SETTINGS = [
  'packages', 'catalog', 'catalogs', 'overrides', 'packageExtensions', 'peerDependencyRules', 'ignoredOptionalDependencies', 'updateConfig',
  'minimumReleaseAge', 'minimumReleaseAgeExclude', 'minimumReleaseAgeStrict', 'autoInstallPeers', 'resolutionMode', 'savePrefix', 'saveExact',
  'linkWorkspacePackages', 'injectWorkspacePackages', 'supportedArchitectures',
]
const MANIFEST_FIELDS = [
  'name', 'version', 'private', 'workspaces', 'dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies', 'peerDependenciesMeta',
  'bundleDependencies', 'bundledDependencies', 'overrides', 'resolutions', 'engines', 'os', 'cpu',
]
const pick = (from: object, keys: string[]) => Object.fromEntries(Object.entries(from).filter(([key]) => keys.includes(key)))
const strings = (value: unknown): string[] => (typeof value === 'string' ? [value] : value && typeof value === 'object' ? Object.values(value).flatMap(strings) : [])
const isOutside = (path: string) => normalize(path).startsWith('..') || path.startsWith('/')

/** Git and web addresses would be fetched during the scan, from wherever a stranger's project says. */
export function isFromRegistry(spec: string, folder = '.'): boolean {
  if (/^(npm|workspace|catalog):/.test(spec)) return true
  const local = /^(?:file|link):(.*)/.exec(spec)?.[1]
  return local === undefined ? !/[:/]/.test(spec) : !/^[/~]/.test(local) && !isOutside(join(folder, local))
}

function refuseOutside(specs: string[], folder?: string) {
  const outside = specs.find((spec) => !isFromRegistry(spec, folder))
  if (outside) throw new Error(`it depends on ${outside}, which isn't in the npm registry`)
}

/** Patterns that could reach out of the copy, including ones like ".{.,x}" or "{/x,y}" that only do so once expanded. */
function isUnsafePattern(pattern: string): boolean {
  if (/^!?[/~]|\.\.|\\/.test(pattern)) return true
  if (/^![^!(]/.test(pattern)) return false // only leaves folders out
  return /[{([,|][/~,|})\]]/.test(pattern) || pattern.split('/').some((part) => part.includes('.') && /[{}()[\],|]/.test(part))
}

/** A pnpm-workspace.yaml with only the settings that pick versions, written out again from what we read. */
export function safeWorkspace(text: string): string {
  const settings = pick(Object(parseYaml(text)), PNPM_SETTINGS) as Record<string, Yaml>
  refuseOutside(strings([settings.catalog, settings.catalogs, settings.overrides, settings.packageExtensions]))
  if (strings(settings.packages).some(isUnsafePattern)) throw new Error('a workspace folder may be outside the project')
  return toYaml(settings).trimStart()
}

/** Why an update couldn't be tried, in words. */
function whyNot(error: Error & { stderr?: string }, manager: Manager): string {
  if (/ERESOLVE/.test(error.stderr ?? '')) return 'npm says its dependencies conflict with each other'
  if (manager === 'pnpm' && isPnpmMissing(error)) return "pnpm isn't set up on this Mac"
  return (error.stderr?.trim() || error.message).split('\n')[0]
}

/** Runs the suggested commands on a temporary copy, so what we claim they fix is what they fix. */
async function tryUpdate(project: Project, isPublic: (name: string) => boolean): Promise<{ lock: Lock; commands: string[]; bumpError?: Error }> {
  const { dir, manager, members } = project
  const temp = realpathSync(mkdtempSync(join(tmpdir(), 'fixfirst-')))
  try {
    const direct = new Set<string>()
    for (const member of ['.', ...members]) {
      // The lockfile may come from a stranger: don't let it point outside the copy.
      if (isOutside(member) || !`${realpathSync(join(dir, member))}/`.startsWith(`${realpathSync(dir)}/`)) throw new Error(`workspace folder ${member} is outside the project`)
      const original = JSON.parse(readFileSync(join(dir, member, 'package.json'), 'utf8')) as Manifest & { pnpm?: object }
      // Leaves out packageManager, which could make us download and run the project's own choice of one.
      const manifest: Manifest = { ...pick(original, MANIFEST_FIELDS), ...(original.pnpm && { pnpm: pick(original.pnpm, PNPM_SETTINGS) }) }
      const { dependencies, devDependencies, optionalDependencies, peerDependencies, overrides, resolutions, workspaces } = manifest
      const { overrides: pnpmOverrides, packageExtensions } = (manifest.pnpm ?? {}) as Manifest
      refuseOutside(strings([dependencies, devDependencies, optionalDependencies, peerDependencies, overrides, resolutions, pnpmOverrides, packageExtensions]), member)
      if (strings(workspaces).some(isUnsafePattern)) throw new Error('a workspace folder may be outside the project')
      for (const group of [manifest.dependencies, manifest.devDependencies, manifest.optionalDependencies]) {
        for (const name of Object.keys(group ?? {})) if (manager === 'pnpm' || member === '.') direct.add(name)
      }
      mkdirSync(join(temp, member), { recursive: true })
      writeFileSync(join(temp, member, 'package.json'), JSON.stringify(manifest))
    }
    // .npmrc and .pnpmfile.cjs stay behind on purpose: both can make the package manager run code.
    writeFileSync(join(temp, LOCKS[manager]), manager === 'pnpm' ? projectPart(project.lock) : project.lock)
    const isWorkspace = manager === 'pnpm' && existsSync(join(dir, 'pnpm-workspace.yaml'))
    if (isWorkspace) writeFileSync(join(temp, 'pnpm-workspace.yaml'), safeWorkspace(readFileSync(join(dir, 'pnpm-workspace.yaml'), 'utf8')))

    const flags = manager === 'npm' ? ['--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund'] : ['--lockfile-only', '--ignore-scripts', '--ignore-pnpmfile']
    const read = () => ({ npm: readNpmLock, pnpm: readPnpmLock })[manager](readFileSync(join(temp, LOCKS[manager]), 'utf8'))
    const attempt = async (args: string[]) => {
      await run(manager, [...args, ...flags], { cwd: temp, timeout: 180_000 })
      return `${manager} ${args.join(' ')}`
    }
    const update = isWorkspace ? ['-r', 'update'] : ['update']
    const commands = [await attempt(update)]
    let lock = read()

    // Pinned direct dependencies don't move with "update", so ask for those by version. Copies that other
    // packages bring in may be of another major, and asking for those would change yours instead.
    const own = lock.deps.filter((d) => direct.has(d.name) && isPublic(d.name) && lock.direct.has(`${d.name}@${d.version}`))
    const versions = Map.groupBy(own, (d) => d.name)
    const candidates = [...versions].flatMap(([, deps]) => (new Set(deps.map((d) => d.version)).size === 1 ? [deps[0]] : []))
    const left = await vulnsIn(candidates.map((d) => [d]))
    const stuck = candidates.filter((_, i) => left[i].size > 0)
    const bumps: string[] = []
    let bumpError: Error | undefined
    for (const { name, version } of stuck) {
      const stdout = await run('npm', ['view', name, 'versions', '--json'], { cwd: temp })
      const to = safeBump(version, [JSON.parse(stdout) as string | string[]].flat())
      if (to) bumps.push(`${name}@${to}`)
    }
    if (bumps.length > 0) {
      try {
        commands.push(await attempt([...(manager === 'npm' ? ['install'] : update), ...bumps]))
        lock = read()
      } catch (error) {
        // Usually a conflict with something else. What "update" alone fixes still stands.
        bumpError = error as Error
      }
    }
    return { lock, commands, bumpError }
  } finally {
    rmSync(temp, { recursive: true, force: true })
  }
}

export async function scanProjects(roots: string[], progress = (_: string) => {}): Promise<{ packages: Package[]; warnings: string[]; projects: number; failed: boolean }> {
  const warnings: string[] = []
  const all = new Map<string, Project>()
  let failed = false
  for (const root of roots) {
    try {
      const found = findProjects(root)
      warnings.push(...found.warnings)
      failed ||= found.failed
      for (const p of found.projects) all.set(p.label, p)
    } catch (error) {
      failed = true
      const why = { ENOENT: "there's no such folder", ENOTDIR: "it isn't a folder" }[(error as { code?: string }).code ?? ''] ?? (error as Error).message
      warnings.push(`${root} was NOT checked: ${why}`)
    }
  }
  if (all.size === 0) return { packages: [], warnings, projects: 0, failed }

  const npm = await npmRegistries()
  if (!npm.isDefaultPublic) throw new Error(PRIVATE_DEFAULT)
  const usesPnpm = [...all.values()].some((p) => p.manager === 'pnpm')
  const pnpm = usesPnpm ? await pnpmRegistries().catch(() => null) : npm
  const usable = [...all.values()].filter((p) => p.manager === 'npm' || pnpm?.isDefaultPublic)
  if (usable.length < all.size) {
    failed = true
    warnings.push(`pnpm projects were NOT checked: ${pnpm ? "your pnpm settings use a private registry, so package names shouldn't be sent out" : "couldn't read your pnpm settings"}`)
  }
  const scopes = [...npm.scopes, ...(pnpm?.scopes ?? [])]
  const isPublic = (name: string) => !scopes.some((s) => name.startsWith(s))
  const projects = mergeCopies(usable)
  for (const p of projects) {
    const hidden = p.skipped.length + p.deps.filter((d) => !isPublic(d.name)).length
    if (hidden > 0) warnings.push(`${p.label}: ${hidden} ${hidden === 1 ? 'package was' : 'packages were'} NOT checked, because they don't come from the public npm registry`)
    p.deps = p.deps.filter((d) => isPublic(d.name))
    p.skipped = p.skipped.filter(isPublic)
  }

  const before = await vulnsIn(projects.map((p) => p.deps))
  const packages: Package[] = []
  const queue = projects.flatMap((project, i) => (before[i].size > 0 ? [{ project, vulns: before[i] }] : []))
  const total = queue.length
  progress(`Projects found: ${usable.length}, ${total} with vulnerabilities. Trying updates on temporary copies...`)
  const worker = async () => {
    for (let job = queue.shift(); job; job = queue.shift()) {
      const { project, vulns } = job
      let after: Map<string, Dep> | null = null
      let commands: string[] = []
      let untested = false
      try {
        if (project.ownRegistry) throw new Error('it uses a private registry')
        if (project.skipped.length > 0) throw new Error("some of its packages don't come from the public npm registry")
        const result = await tryUpdate(project, isPublic)
        // A package that moved to another registry can't be checked any more, which isn't the same as fixed.
        if (result.lock.skipped.some(isPublic)) throw new Error('the updated packages come from another registry')
        after = (await vulnsIn([result.lock.deps.filter((d) => isPublic(d.name))]))[0]
        commands = result.commands
        if (result.bumpError) {
          untested = true
          failed ||= isLookupFailure(result.bumpError)
          warnings.push(`Couldn't test newer versions of the packages ${project.label} pins: ${whyNot(result.bumpError, project.manager)}`)
        }
      } catch (error) {
        untested = true
        failed ||= isLookupFailure(error as Error)
        warnings.push(`Couldn't work out what updating ${project.label} would fix: ${whyNot(error as Error, project.manager)}`)
      }
      const adds = after ? newIn(after, vulns) : []
      const bad = after && malwareIn(after)
      if (bad) {
        warnings.push(`Don't update ${project.label}: that would install ${bad.inside}, which is listed as malicious (${bad.id})`)
        after = null
      }
      const hasHiddenCharacters = clean(project.dir) !== project.dir
      packages.push({
        name: project.label,
        project: true,
        from: '',
        to: after && [...vulns.keys()].some((id) => !after.has(id)) ? '' : null,
        vulns: [...vulns].map(([id, d]) => {
          const still = after?.get(id)
          return { id, inside: still ? `${still.name} ${still.version}` : `${d.name} ${d.version}`, fixed: after !== null && !still, dev: d.dev }
        }),
        adds,
        command: 'none',
        requested: true,
        usedBy: [],
        untested,
        copies: project.copies,
        upgrade: after && !hasHiddenCharacters ? [`cd ${cdTarget(project.dir)}`, ...commands].join(' && ') : '',
        notes: [
          'commit first and run your tests afterwards, because this updates every dependency within your version ranges',
          ...(hasHiddenCharacters ? [`its folder name has hidden characters, so check it before you run: ${commands.join(' && ')}`] : []),
          ...(project.copies.length ? [`the same lockfile is in ${project.copies.join(', ')}, so repeat it there`] : []),
        ],
      })
      progress(`Tried ${packages.length} of ${total} projects`)
    }
  }
  await Promise.all(Array.from({ length: 3 }, worker))
  return { packages, warnings, projects: usable.length, failed }
}
