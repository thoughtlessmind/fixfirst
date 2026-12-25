import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { dirname, join, normalize, resolve } from 'node:path'
import { checked, malwareIn, newIn, npmRegistries, pnpmRegistries, PRIVATE_DEFAULT, vulnsIn, type Dep } from './node.ts'
import { isMajorJump, type Package } from './rank.ts'
import { clean, isLookupFailure, isPublicRegistry, run, tilde, whyNot, type Manager, type Warning } from './run.ts'
import { isModernYarn, readBunLock, readYarnLock, workspacePatterns } from './yarn-bun.ts'
import { parseYaml, toYaml, type Yaml } from './yaml.ts'

type Project = { dir: string; label: string; manager: Manager; deps: Dep[]; members: string[]; skipped: string[]; ownRegistry: boolean; lock: string; /** other folders with the very same lockfile */ copies: string[] }
export type Manifest = Record<string, unknown> & { packageManager?: string; dependencies?: object; devDependencies?: object; optionalDependencies?: object }
type NpmLock = { dependencies?: object; packages?: Record<string, { name?: string; version?: string; resolved?: string; link?: boolean; dev?: boolean }> }
export type Lock = {
  deps: Dep[]
  /** "name@version" of what the project itself asks for, as opposed to what its packages bring in */
  direct: Set<string>
  /** workspace folders, relative to the lockfile */
  members: string[]
  /** names of packages that don't come from the public npm registry */
  skipped: string[]
}

const LOCKS = { npm: 'package-lock.json', pnpm: 'pnpm-lock.yaml', yarn: 'yarn.lock', bun: 'bun.lock' } as const
const MANAGERS = ['npm', 'pnpm', 'yarn', 'bun'] as const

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

/** Private scopes in Yarn's settings files. Null when its default registry is private, or there's no telling. */
export function yarnScopes(yarnrc: string, yarnrcYml: string): string[] | null {
  const scopes: string[] = []
  let isPrivate = false
  const add = (scope: string, url: unknown) => {
    if (url === undefined || isPublicRegistry(url)) return
    if (scope) scopes.push(`@${scope.replace(/^@/, '')}/`)
    else isPrivate = true
  }
  // Classic Yarn: registry "https://...", or "@scope:registry" "https://..."
  for (const [, scope, url] of yarnrc.matchAll(/^[^\S\r\n]*["']?(?:(@[^:\s"']+):)?registry["']?[^\S\r\n]+["']?([^\s"']*)/gm)) add(scope ?? '', url)
  try {
    const { npmRegistryServer, npmScopes } = Object(parseYaml(yarnrcYml, '.yarnrc.yml')) as { npmRegistryServer?: string; npmScopes?: Record<string, { npmRegistryServer?: string } | null> }
    add('', npmRegistryServer)
    for (const [scope, settings] of Object.entries(npmScopes ?? {})) add(scope, settings?.npmRegistryServer)
  } catch {
    if (/registr|scopes|\\/i.test(yarnrcYml)) return null
  }
  return isPrivate ? null : scopes
}

/** We don't read TOML, so any registry in Bun's settings that isn't plainly npm's own counts as private. */
export function isBunPrivate(bunfig: string): boolean {
  if (!/registry|scopes|\\/i.test(bunfig.replace(/^\s*#.*$/gm, ''))) return false
  const urls = bunfig.match(/https?:[^"'\s]+/g) ?? []
  return /[$\\]/.test(bunfig) || /scopes/i.test(bunfig) || urls.length === 0 || !urls.every(isPublicRegistry)
}

/** Settings also apply from folders above, such as a workspace's root. Your home folder's are npm's to report, but Yarn's and Bun's are not. */
function scopesFor(dir: string, managers: Manager[]): string[] | null {
  const [usesYarn, usesBun] = [managers.includes('yarn'), managers.includes('bun')]
  const isSet = (pattern: RegExp) => Object.entries(process.env).some(([key, url]) => pattern.test(key) && url && !isPublicRegistry(url))
  if ((usesYarn && isSet(/^yarn_(npm_)?registry(_server)?$/i)) || (usesBun && isSet(/^bun_config_registry$/i))) return null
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
  const addOwn = (at: string): boolean => {
    const scopes = usesYarn ? yarnScopes(read(join(at, '.yarnrc')), read(join(at, '.yarnrc.yml'))) : []
    if (!scopes || (usesBun && isBunPrivate(read(join(at, 'bunfig.toml')) + read(join(at, '.bunfig.toml'))))) return false
    all.push(...scopes)
    return true
  }
  if (!addOwn(home) || (process.env.XDG_CONFIG_HOME && !addOwn(process.env.XDG_CONFIG_HOME))) return null
  for (let at = start; ; at = dirname(at)) {
    if (at === home && at !== start) return all
    const scopes = projectScopes(read(join(at, '.npmrc')), read(join(at, 'pnpm-workspace.yaml')))
    if (!scopes || !addOwn(at)) return null
    all.push(...scopes)
    if (at === dirname(at)) return all
  }
}

function manifestIn(dir: string, folder: string): Manifest | null {
  const path = join(dir, folder, 'package.json')
  return !isOutside(folder) && existsSync(path) ? (JSON.parse(readFileSync(path, 'utf8')) as Manifest) : null
}

const readLock = (manager: Manager, text: string, dir: string): Lock =>
  ({ npm: readNpmLock, pnpm: readPnpmLock, bun: readBunLock, yarn: (t: string) => readYarnLock(t, dir, (folder) => manifestIn(dir, folder)) })[manager](text)

export function findProjects(root: string): { projects: Project[]; warnings: Warning[]; failed: boolean } {
  const projects: Project[] = []
  const warnings: Warning[] = []
  let failed = false
  /** Folders whose dependencies are in a lockfile further up. */
  const covered = new Set<string>()
  const visit = (dir: string, isCovered: boolean) => {
    const entries = readdirSync(dir, { withFileTypes: true })
    const has = (name: string) => entries.some((e) => e.name === name && e.isFile())
    const label = tilde(dir)
    const found = MANAGERS.filter((m) => has(LOCKS[m]))
    const others = found.length ? [] : ['bun.lockb', 'npm-shrinkwrap.json'].filter(has)
    const isLocked = isCovered || covered.has(dir) || others.length > 0 || found.length > 0
    // Until a lockfile is read, there's no telling which folders below it covers.
    let coversAll = isCovered || others.length > 0
    if (has('package.json')) {
      try {
        const { packageManager, dependencies, devDependencies, optionalDependencies } = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')) as Manifest
        const wanted = strings([dependencies, devDependencies, optionalDependencies]).filter((spec) => !/^(workspace|file|link):/.test(spec))
        if (!isLocked && wanted.length > 0) warnings.push({ name: label, text: " was NOT checked: there's no lockfile" })
        const declared = found.filter((m) => packageManager?.startsWith(`${m}@`))
        const used = declared.length ? declared : found
        for (const m of found.filter((m) => !used.includes(m))) {
          warnings.push(`${label} has a leftover ${LOCKS[m]}: its package.json says it uses ${used[0]}. Ignored it.`)
        }
        if (found.length === 0 && others.length > 0) warnings.push({ name: label, text: ` was NOT checked: fixfirst can't read ${others[0]}${others[0] === 'bun.lockb' ? '. "bun install --save-text-lockfile" makes one it can' : ' yet'}` })
        const scopes = found.length ? scopesFor(dir, used) : []
        if (found.length && scopes === null) {
          coversAll = true
          warnings.push({ name: label, text: " was NOT checked: a private registry, or settings fixfirst can't read, mean its package names shouldn't be sent out" })
        } else if (scopes) {
          for (const manager of used) {
            const lock = readFileSync(join(dir, LOCKS[manager]), 'utf8')
            const { deps, members, skipped } = readLock(manager, lock, dir)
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
        warnings.push({ name: label, text: ` was NOT checked: ${(error as Error).message}` })
      }
    }
    for (const e of entries) {
      if (e.isDirectory() && e.name !== 'node_modules' && !e.name.startsWith('.')) {
        try {
          visit(join(dir, e.name), coversAll)
        } catch (error) {
          failed = true
          warnings.push({ name: `${label}/${e.name}`, text: ` was NOT checked: ${(error as Error).message}` })
        }
      }
    }
  }
  visit(resolve(root), false)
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
const YARN_SETTINGS = ['catalog', 'catalogs', 'packageExtensions', 'defaultSemverRangePrefix', 'npmMinimalAgeGate', 'npmPreapprovedPackages', 'supportedArchitectures']
const MANIFEST_FIELDS = [
  'name', 'version', 'private', 'workspaces', 'dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies', 'peerDependenciesMeta',
  'bundleDependencies', 'bundledDependencies', 'catalog', 'catalogs', 'overrides', 'resolutions', 'engines', 'os', 'cpu',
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

/** A pnpm-workspace.yaml or .yarnrc.yml with only the settings that pick versions, written out again from what we read. */
export function safeWorkspace(text: string, file?: string): string {
  const settings = pick(Object(parseYaml(text, file)), file ? YARN_SETTINGS : PNPM_SETTINGS) as Record<string, Yaml>
  refuseOutside(strings([settings.catalog, settings.catalogs, settings.overrides, settings.packageExtensions]))
  if (strings(settings.packages).some(isUnsafePattern)) throw new Error('a workspace folder may be outside the project')
  return toYaml(settings).trimStart()
}

/** The commands each package manager needs, and the flags that keep a trial to the lockfile, with scripts off. */
function commandsFor(manager: Manager, isWorkspace: boolean, isModern: boolean): { update: string[]; bump: string[]; /** for development packages, where they need another command */ devBump?: string[]; flags: string[] } {
  if (manager === 'npm') return { update: ['update'], bump: ['install'], flags: ['--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund'] }
  if (manager === 'pnpm') {
    const update = isWorkspace ? ['-r', 'update'] : ['update']
    return { update, bump: update, flags: ['--lockfile-only', '--ignore-scripts', '--ignore-pnpmfile'] }
  }
  if (manager === 'bun') {
    const update = isWorkspace ? ['update', '-r'] : ['update']
    return { update, bump: update, flags: ['--lockfile-only', '--ignore-scripts'] }
  }
  if (isModern) return { update: ['up', '-R', '**'], bump: ['up'], flags: ['--mode=update-lockfile'] }
  // Classic Yarn can't update just the lockfile, so this one downloads the packages too.
  const flags = ['--ignore-scripts', '--non-interactive']
  // In a workspace, "upgrade" silently leaves development packages as they were.
  return isWorkspace ? { update: ['upgrade'], bump: ['upgrade', '-W'], devBump: ['add', '-W', '-D'], flags } : { update: ['upgrade'], bump: ['upgrade'], flags }
}

/** Runs the suggested commands on a temporary copy, so what we claim they fix is what they fix. */
async function tryUpdate(project: Project, isPublic: (name: string) => boolean): Promise<{ lock: Lock; commands: string[]; bumpError?: Error }> {
  const { dir, manager, members } = project
  const temp = realpathSync(mkdtempSync(join(tmpdir(), 'fixfirst-')))
  const isModern = manager === 'yarn' && isModernYarn(project.lock)
  // npm and classic Yarn can only move the root's own packages by name.
  const movesMembers = manager === 'pnpm' || manager === 'bun' || isModern
  try {
    const direct = new Set<string>()
    const rootDev = new Set<string>()
    for (const member of ['.', ...members]) {
      // The lockfile may come from a stranger: don't let it point outside the copy.
      if (isOutside(member) || !`${realpathSync(join(dir, member))}/`.startsWith(`${realpathSync(dir)}/`)) throw new Error(`workspace folder ${member} is outside the project`)
      const original = JSON.parse(readFileSync(join(dir, member, 'package.json'), 'utf8')) as Manifest & { pnpm?: object }
      // Leaves out packageManager, which could make us download and run the project's own choice of one.
      const manifest: Manifest = { ...pick(original, MANIFEST_FIELDS), ...(original.pnpm && { pnpm: pick(original.pnpm, PNPM_SETTINGS) }) }
      const { dependencies, devDependencies, optionalDependencies, peerDependencies, overrides, resolutions, catalog, catalogs } = manifest
      const { catalog: bunCatalog, catalogs: bunCatalogs } = Object(manifest.workspaces) as Manifest
      const { overrides: pnpmOverrides, packageExtensions } = (manifest.pnpm ?? {}) as Manifest
      refuseOutside(strings([dependencies, devDependencies, optionalDependencies, peerDependencies, overrides, resolutions, pnpmOverrides, packageExtensions, catalog, catalogs, bunCatalog, bunCatalogs]), member)
      if (workspacePatterns(manifest).some(isUnsafePattern)) throw new Error('a workspace folder may be outside the project')
      if (member === '.') for (const name of Object.keys(devDependencies ?? {})) rootDev.add(name)
      for (const group of [manifest.dependencies, manifest.devDependencies, manifest.optionalDependencies]) {
        for (const name of Object.keys(group ?? {})) if (movesMembers || member === '.') direct.add(name)
      }
      // The Yarn that made the lockfile, if it's an official one already on this Mac. Ours may be too old to read it.
      if (isModern && member === '.' && /^yarn@\d+\.\d+\.\d+(\+[\w.]+)?$/.test(original.packageManager ?? '')) manifest.packageManager = original.packageManager
      mkdirSync(join(temp, member), { recursive: true })
      writeFileSync(join(temp, member, 'package.json'), JSON.stringify(manifest))
    }
    // .npmrc, .pnpmfile.cjs and Yarn's own copy and plugins stay behind on purpose: all can make the package manager run code.
    writeFileSync(join(temp, LOCKS[manager]), manager === 'pnpm' ? projectPart(project.lock) : project.lock)
    const isPnpmWorkspace = manager === 'pnpm' && existsSync(join(dir, 'pnpm-workspace.yaml'))
    if (isPnpmWorkspace) writeFileSync(join(temp, 'pnpm-workspace.yaml'), safeWorkspace(readFileSync(join(dir, 'pnpm-workspace.yaml'), 'utf8')))

    if (isModern && existsSync(join(dir, '.yarnrc.yml'))) writeFileSync(join(temp, '.yarnrc.yml'), safeWorkspace(readFileSync(join(dir, '.yarnrc.yml'), 'utf8'), '.yarnrc.yml'))
    if (manager === 'bun' && existsSync(join(dir, 'bunfig.toml')) && /minimumReleaseAge/.test(readFileSync(join(dir, 'bunfig.toml'), 'utf8'))) throw new Error('its bunfig.toml limits how new a version may be')
    if (manager === 'yarn') {
      const version = await run('yarn', ['--version'], { cwd: temp }).catch(() => '')
      if (!/^\d/.test(version) || version.startsWith('1.') === isModern) throw new Error(`it needs ${isModern ? 'Yarn 2 or newer' : 'Yarn 1'}, which isn't set up on this Mac`)
    }

    const { update, bump, devBump, flags } = commandsFor(manager, manager === 'pnpm' ? isPnpmWorkspace : members.length > 0, isModern)
    const read = () => readLock(manager, readFileSync(join(temp, LOCKS[manager]), 'utf8'), temp)
    const attempt = async (args: string[]) => {
      await run(manager, [...args, ...flags], { cwd: temp, timeout: 180_000 })
      return `${manager} ${args.map(shellQuote).join(' ')}`
    }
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
    const devBumps: string[] = []
    let bumpError: Error | undefined
    for (const { name, version } of stuck) {
      const stdout = await run('npm', ['view', name, 'versions', '--json'], { cwd: temp })
      const to = safeBump(version, [JSON.parse(stdout) as string | string[]].flat())
      if (to) (devBump && rootDev.has(name) ? devBumps : bumps).push(`${name}@${to}`)
    }
    for (const [command, names] of [[bump, bumps], [devBump ?? bump, devBumps]]) {
      if (names.length === 0) continue
      try {
        commands.push(await attempt([...command, ...names]))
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

export async function scanProjects(roots: string[], progress = (_: string) => {}): Promise<{ packages: Package[]; warnings: Warning[]; projects: number; failed: boolean }> {
  const warnings: Warning[] = []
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
      warnings.push({ name: root, text: ` was NOT checked: ${why}` })
    }
  }
  if (all.size === 0) return { packages: [], warnings, projects: 0, failed }

  const npm = await npmRegistries()
  if (!npm.isDefaultPublic) throw new Error(PRIVATE_DEFAULT)
  const usesPnpm = [...all.values()].some((p) => p.manager === 'pnpm')
  const pnpm = usesPnpm ? await pnpmRegistries().catch(() => null) : npm
  const usable = [...all.values()].filter((p) => p.manager !== 'pnpm' || pnpm?.isDefaultPublic)
  if (usable.length < all.size) {
    failed = true
    warnings.push(`pnpm projects were NOT checked: ${pnpm ? "your pnpm settings use a private registry, so package names shouldn't be sent out" : "couldn't read your pnpm settings"}`)
  }
  const scopes = [...npm.scopes, ...(pnpm?.scopes ?? [])]
  const isPublic = (name: string) => !scopes.some((s) => name.startsWith(s))
  const projects = mergeCopies(usable)
  for (const p of projects) {
    const hidden = p.skipped.length + p.deps.filter((d) => !isPublic(d.name)).length
    if (hidden > 0) warnings.push({ name: `${hidden} ${hidden === 1 ? 'package' : 'packages'} in ${p.label}`, text: ` ${hidden === 1 ? 'was' : 'were'} NOT checked: not from the public npm registry` })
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
          warnings.push({ name: project.label, text: ` was checked, but newer versions of pinned packages couldn't be tested: ${whyNot(result.bumpError, project.manager)}` })
        }
      } catch (error) {
        untested = true
        failed ||= isLookupFailure(error as Error)
        warnings.push({ name: project.label, text: ` was checked, but the update couldn't be tested: ${whyNot(error as Error, project.manager)}` })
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
          `commit first, because this updates every dependency within your version ranges${project.manager === 'bun' ? ', and raises the ranges in package.json to match' : ''}`,
          ...(hasHiddenCharacters ? [`its folder name has hidden characters, so check it before you run: ${commands.join(' && ')}`] : []),
        ],
        after: ['run your tests', ...(project.copies.length ? [`repeat it in ${project.copies.join(', ')}, which has the same lockfile`] : [])],
      })
      progress(`Tried ${packages.length} of ${total} projects`)
    }
  }
  await Promise.all(Array.from({ length: 3 }, worker))
  return { packages, warnings, projects: usable.length, failed }
}
