import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, normalize, resolve } from 'node:path'
import { isPackage, newIn, npmRegistries, pnpmRegistries, PRIVATE_DEFAULT, vulnsIn, type Dep } from './node.ts'
import { isMajorJump, type Package } from './rank.ts'
import { clean, isPnpmMissing, isPublicRegistry, run, tilde } from './run.ts'

type Manager = 'npm' | 'pnpm'
type Project = { dir: string; label: string; manager: Manager; deps: Dep[]; members: string[]; skipped: string[]; ownRegistry: boolean; lock: string; /** other folders with the very same lockfile */ copies: string[] }
type Manifest = Record<string, unknown> & { packageManager?: string; dependencies?: object; devDependencies?: object; optionalDependencies?: object }
type NpmLock = { packages?: Record<string, { name?: string; version?: string; resolved?: string; link?: boolean; dev?: boolean }> }
type Lock = { deps: Dep[]; /** workspace folders, relative to the lockfile */ members: string[]; /** names of packages that don't come from the public npm registry */ skipped: string[] }

const LOCKS = { npm: 'package-lock.json', pnpm: 'pnpm-lock.yaml' } as const

function checked(name: string, version: string, dev: boolean): Dep {
  if (!isPackage(name, version)) throw new Error('its lockfile has a package name or version that npm would never write')
  return { name, version, dev }
}

/** Public packages in a package-lock.json, and the names of the ones from another registry, git or disk. */
export function readNpmLock(text: string): Lock {
  const { packages } = JSON.parse(text) as NpmLock
  if (!packages) throw new Error('its package-lock.json is in the old npm 6 format; run "npm install" with a newer npm')
  const lock: Lock = { deps: [], members: Object.keys(packages).filter((path) => path && !path.includes('node_modules/')), skipped: [] }
  for (const [path, p] of Object.entries(packages)) {
    if (!path.includes('node_modules/') || p.link || !p.version) continue
    const name = p.name ?? path.split('node_modules/').at(-1)!
    if (p.resolved && !isPublicRegistry(p.resolved)) lock.skipped.push(name)
    else lock.deps.push(checked(name, p.version, p.dev === true))
  }
  return lock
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

/** Newer pnpm versions put a second document, about pnpm itself, before the project's own. */
const projectPart = (lock: string) => lock.replace(/\r\n?/g, '\n').split(/^--- *$/m).at(-1)!

/** Public packages in a pnpm-lock.yaml, from its `packages:` section, and the names of the rest. */
export function readPnpmLock(text: string): Lock {
  const lock = projectPart(text)
  const version = /^lockfileVersion: '?(\d+)/m.exec(lock)?.[1]
  if (!version || Number(version) < 9) throw new Error('its pnpm-lock.yaml is from pnpm 8 or older; run "pnpm install" with a newer pnpm')
  const section = (name: string) => lock.split(new RegExp(`^${name}:$`, 'm'))[1]?.split(/^\S/m)[0] ?? ''
  const importers = section('importers')
  const shipped = shippedInPnpm(importers, section('snapshots'))
  const members = [...importers.matchAll(/^ {2}'?([^'\s][^':]*)'?:/gm)].map(([, path]) => path).filter((path) => path !== '.')
  const result: Lock = { deps: [], members, skipped: [] }
  for (const entry of section('packages').split(/^(?= {2}\S)/m).filter((e) => e.trim())) {
    const key = entry.split('\n')[0].trim().replace(/:$/, '').replace(/^'(.*)'$/, '$1')
    const tarball = /\btarball: ['"]?([^\s,'"}]+)/.exec(entry)?.[1]
    const [, name, version] = /^(@?[^@\s]+)@(\d+\.\d+\.\d+[^:(\s]*)$/.exec(key) ?? []
    // Versions that aren't plain semver are git, tarball or local dependencies.
    if (!name || (tarball && !isPublicRegistry(tarball))) result.skipped.push(name ?? key)
    else result.deps.push(checked(name, version, shipped !== null && !shipped.has(key)))
  }
  return result
}

/** The top-level sections of a pnpm-workspace.yaml, by name. */
function yamlSections(text: string): Map<string, string> {
  const sections = new Map<string, string>()
  let name = ''
  // YAML also ends lines at these, so a setting can't hide behind one.
  for (const line of text.split(/\r\n|[\r\n\u0085\u2028\u2029]/)) {
    const key = /^(['"]?)([\w-]+)\1\s*:/.exec(line)
    if (key) name = key[2]
    else if (/^[^\s#-]/.test(line)) name = '' // something else at the top level, such as a flow mapping
    if (name) sections.set(name, `${sections.get(name) ?? ''}${line}\n`)
  }
  return sections
}

/** Registries set in the project's own files. Null when its default registry is private. */
export function projectScopes(npmrc: string, workspace: string): string[] | null {
  const scopes: string[] = []
  for (const [, key, url] of npmrc.matchAll(/^\s*["']?(@[^:\s"']+:registry|registry)["']?\s*=\s*["']?([^\s"']*)/gm)) {
    if (isPublicRegistry(url)) continue
    if (key === 'registry') return null
    scopes.push(key.split(':')[0])
  }
  const sections = [...yamlSections(workspace)].filter(([key]) => /registr/i.test(key))
  if (sections.length === 0 && /registr/i.test(workspace.replace(/#.*/g, ''))) return null // written in a way we can't read
  for (const [, text] of sections) {
    const urls = text.match(/https?:\/\/[^\s'",}]+/g) ?? []
    if (urls.length > 0 && urls.every(isPublicRegistry)) continue
    const named = text.replace(/https?:\/\/[^\s'",}]+/g, '').match(/@[\w.~-]+/g) ?? []
    const main = /\bdefault['"]?\s*:\s*['"]?([^\s'",}]+)/.exec(text)?.[1]
    if (named.length === 0 || /['"]@['"]/.test(text) || (main && !isPublicRegistry(main))) return null
    scopes.push(...named)
  }
  return scopes.map((scope) => `${scope}/`)
}

export function findProjects(root: string): { projects: Project[]; warnings: string[] } {
  const projects: Project[] = []
  const warnings: string[] = []
  const unlocked: string[] = []
  const visit = (dir: string, covered: boolean) => {
    const entries = readdirSync(dir, { withFileTypes: true })
    const has = (name: string) => entries.some((e) => e.name === name && e.isFile())
    const label = tilde(dir)
    const others = ['yarn.lock', 'bun.lock', 'bun.lockb', 'npm-shrinkwrap.json'].filter(has)
    const isLocked = covered || others.length > 0 || has(LOCKS.npm) || has(LOCKS.pnpm)
    if (has('package.json')) {
      try {
        const { packageManager, dependencies, devDependencies, optionalDependencies } = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')) as Manifest
        if (!isLocked && Object.keys({ ...dependencies, ...devDependencies, ...optionalDependencies }).length > 0) unlocked.push(label)
        const found = (['npm', 'pnpm'] as const).filter((m) => has(LOCKS[m]))
        const declared = found.filter((m) => packageManager?.startsWith(`${m}@`))
        const used = declared.length ? declared : found
        for (const m of found.filter((m) => !used.includes(m))) {
          warnings.push(`${label} has a leftover ${LOCKS[m]}: its package.json says it uses ${used[0]}. Ignored it.`)
        }
        if (found.length === 0 && others.length > 0) warnings.push(`${label} was NOT checked: fixfirst can't read ${others[0]} yet`)
        // Follows links, unlike `has`: a linked .npmrc still counts.
        const read = (name: string) => (statSync(join(dir, name), { throwIfNoEntry: false })?.isFile() ? readFileSync(join(dir, name), 'utf8') : '')
        const scopes = projectScopes(read('.npmrc'), read('pnpm-workspace.yaml'))
        if (found.length && scopes === null) {
          warnings.push(`${label} was NOT checked: it uses a private registry, so its package names shouldn't be sent out`)
        } else if (scopes) {
          for (const manager of used) {
            const lock = readFileSync(join(dir, LOCKS[manager]), 'utf8')
            const { deps, members, skipped } = { npm: readNpmLock, pnpm: readPnpmLock }[manager](lock)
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
        warnings.push(`${label} was NOT checked: ${(error as Error).message}`)
      }
    }
    for (const e of entries) {
      if (e.isDirectory() && e.name !== 'node_modules' && !e.name.startsWith('.')) {
        try {
          visit(join(dir, e.name), isLocked)
        } catch (error) {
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
  return { projects, warnings }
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

/** A pnpm-workspace.yaml with only the settings that pick versions. */
export function safeWorkspace(text: string): string {
  const sections = pick(Object.fromEntries(yamlSections(text)), PNPM_SETTINGS) as Record<string, string>
  // A value follows its key, or sits alone on the next line.
  const values = (text = '') => [...text.matchAll(/(?::[ \t]+|^[ \t]+(?!.*:(?:[ \t]|$)))['"]?([^'"\s,}#]+)/gm)].map(([, value]) => value)
  refuseOutside([sections.catalog, sections.catalogs, sections.overrides, sections.packageExtensions].flatMap(values))
  if (/\.\.\/|['"\s]\//.test((sections.packages ?? '').replace(/#.*/g, ''))) throw new Error('a workspace folder is outside the project')
  return Object.values(sections).join('')
}

/** Runs the suggested commands on a temporary copy, so what we claim they fix is what they fix. */
async function tryUpdate(project: Project): Promise<{ lock: Lock; commands: string[] }> {
  const { dir, manager, members } = project
  const temp = realpathSync(mkdtempSync(join(tmpdir(), 'fixfirst-')))
  try {
    const direct = new Map<string, string>()
    for (const member of ['.', ...members]) {
      // The lockfile may come from a stranger: don't let it point outside the copy.
      if (isOutside(member) || !`${realpathSync(join(dir, member))}/`.startsWith(`${realpathSync(dir)}/`)) throw new Error(`workspace folder ${member} is outside the project`)
      const original = JSON.parse(readFileSync(join(dir, member, 'package.json'), 'utf8')) as Manifest & { pnpm?: object }
      // Leaves out packageManager, which could make us download and run the project's own choice of one.
      const manifest: Manifest = { ...pick(original, MANIFEST_FIELDS), ...(original.pnpm && { pnpm: pick(original.pnpm, PNPM_SETTINGS) }) }
      const { dependencies, devDependencies, optionalDependencies, peerDependencies, overrides, resolutions, workspaces } = manifest
      const { overrides: pnpmOverrides, packageExtensions } = (manifest.pnpm ?? {}) as Manifest
      refuseOutside(strings([dependencies, devDependencies, optionalDependencies, peerDependencies, overrides, resolutions, pnpmOverrides, packageExtensions]), member)
      if (strings(workspaces).some(isOutside)) throw new Error('a workspace folder is outside the project')
      for (const group of [manifest.dependencies, manifest.devDependencies, manifest.optionalDependencies]) {
        for (const name of Object.keys(group ?? {})) if (manager === 'pnpm' || member === '.') direct.set(name, member)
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

    // Pinned direct dependencies don't move with "update", so ask for those by version.
    const [left] = await vulnsIn([lock.deps])
    const stuck = new Map([...left.values()].filter((d) => direct.has(d.name)).map((d) => [d.name, d.version]))
    const bumps: string[] = []
    for (const [name, version] of stuck) {
      const stdout = await run('npm', ['view', name, 'versions', '--json'], { cwd: temp })
      const to = safeBump(version, [JSON.parse(stdout) as string | string[]].flat())
      if (to) bumps.push(`${name}@${to}`)
    }
    if (bumps.length > 0) {
      try {
        commands.push(await attempt([...(manager === 'npm' ? ['install'] : update), ...bumps]))
        lock = read()
      } catch {
        // The bump conflicts with something else; what "update" alone fixes still stands.
      }
    }
    return { lock, commands }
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
      try {
        if (project.ownRegistry) throw new Error('it uses a private registry')
        if (project.skipped.length > 0) throw new Error("some of its packages don't come from the public npm registry")
        const result = await tryUpdate(project)
        // A package that moved to another registry can't be checked any more, which isn't the same as fixed.
        if (result.lock.skipped.some(isPublic)) throw new Error('the updated packages come from another registry')
        after = (await vulnsIn([result.lock.deps.filter((d) => isPublic(d.name))]))[0]
        commands = result.commands
      } catch (error) {
        const { stderr, message } = error as Error & { stderr?: string }
        warnings.push(`Couldn't work out what updating ${project.label} would fix: ${/ERESOLVE/.test(stderr ?? '') ? 'npm says its dependencies conflict with each other' : project.manager === 'pnpm' && isPnpmMissing(error as Error) ? "pnpm isn't set up on this Mac" : (stderr?.trim() || message).split('\n')[0]}`)
      }
      const adds = after ? newIn(after, vulns) : []
      const bad = adds.find((v) => v.id.startsWith('MAL-'))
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
