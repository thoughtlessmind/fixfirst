import { existsSync, lstatSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join } from 'node:path'
import { getJson, vulnIds, type Query } from './osv.ts'
import { isMalware, type Package, type Vuln } from './rank.ts'
import { isLookupFailure, isToolMissing, isPublicRegistry, run, tilde, whyNot, type Warning } from './run.ts'

type Release = { version: string; lts: string | false }
type Schedule = Record<string, { end: string }>
export type Dep = { name: string; version: string; /** Only used for development, never shipped. */ dev?: boolean }
export type Tool = Dep & { deps: Dep[] }

/** Newest release of the same major, or the newest LTS once that major is out of support. */
export function nodeTarget(version: string, releases: Release[], schedule: Schedule, now: Date): string | null {
  const major = version.split('.')[0]
  const newestFirst = releases.toSorted((a, b) => b.version.slice(1).localeCompare(a.version.slice(1), 'en', { numeric: true }))
  const ended = Date.parse(schedule[`v${major}`]?.end) < now.getTime()
  const target = newestFirst.find((r) => (ended ? r.lts : r.version.startsWith(`v${major}.`)))?.version.slice(1)
  return target && target !== version ? target : null
}

/** Version managers keep each version in a folder of its own, so the new one may be there already. */
export function isInstalled(execPath: string, from: string, to: string): boolean {
  const path = execPath.replaceAll(from, to)
  return path !== execPath && existsSync(path)
}

export function nodeUpgrade(execPath: string, from: string, to: string): string {
  const installed = isInstalled(execPath, from, to)
  if (execPath.includes('/mise/installs/')) return `mise use -g node@${to}`
  if (execPath.includes('/.nvm/')) return installed ? `nvm alias default ${to}` : `nvm install ${to} --reinstall-packages-from=${from}`
  if (execPath.includes('/fnm')) return installed ? `fnm default ${to}` : `fnm install ${to}`
  if (execPath.includes('/.volta/')) return `volta install node@${to}`
  return ''
}

/** Every different Node your PATH leads to; the first is the one your shell runs. */
async function nodesOnPath(): Promise<{ nodes: { execPath: string; version: string }[]; warnings: string[] }> {
  const dirs = (process.env.PATH ?? '').split(delimiter).filter((dir) => dir && existsSync(join(dir, 'node')))
  const found = await Promise.all(
    // Ask each one, because version managers put a shim on PATH instead of Node itself.
    dirs.map((dir) =>
      run(join(dir, 'node'), ['-p', 'process.execPath + "\\n" + process.versions.node'], { timeout: 10_000 }).then(
        (stdout) => stdout.trim().split('\n'),
        () => null,
      ),
    ),
  )
  const unique = new Map(found.flatMap((f) => (f ? [[f[0], { execPath: f[0], version: f[1] }] as const] : [])))
  const warnings = dirs.filter((_, i) => !found[i]).map((dir) => `${tilde(join(dir, 'node'))} was NOT checked: it doesn't run`)
  return { nodes: [...unique.values()], warnings }
}

export async function scanNode(now: Date): Promise<{ packages: Package[]; warnings: string[] }> {
  const [{ nodes, warnings }, releases, schedule, ratings] = await Promise.all([
    nodesOnPath(),
    getJson<Release[]>('https://nodejs.org/dist/index.json'),
    getJson<Schedule>('https://raw.githubusercontent.com/nodejs/Release/main/schedule.json'),
    // Node's own ratings, which can be lower than the vulnerability database's. Fine to go without.
    getJson<Record<string, { cve: string[]; severity?: string }>>('https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json')
      .then((all) => new Map(Object.values(all).flatMap((v) => v.cve.map((cve) => [cve, v.severity] as const))))
      .catch(() => new Map<string, string | undefined>()),
  ])
  const copies = nodes.flatMap((node, i) => {
    if (node.execPath.includes('/Cellar/')) return [] // the Homebrew scan covers it
    return [{ ...node, command: i === 0 ? ('active' as const) : ('shadowed' as const), to: nodeTarget(node.version, releases, schedule, now) }]
  })
  const query = (version: string): Query => ({ ecosystem: 'Bitnami', name: 'node', version })
  const [before, after] = await Promise.all([
    vulnIds(copies.map((c) => query(c.version))),
    vulnIds(copies.map((c) => query(c.to ?? c.version))),
  ])
  const packages = copies.map((c, i): Package => {
    const home = tilde(dirname(dirname(c.execPath)))
    const upgrade = c.to ? nodeUpgrade(c.execPath, c.version, c.to) : ''
    const stays = `${c.version} stays installed until you remove it`
    const installed = c.to !== null && isInstalled(c.execPath, c.version, c.to)
    return {
      name: c.command === 'active' ? 'Node.js' : `Node.js in ${home}`,
      from: c.version,
      to: c.to,
      vulns: before[i].map((id) => ({ id, severity: ratings.get(id.replace('BIT-node-', 'CVE-')), fixed: !after[i].includes(id) })),
      adds: after[i].filter((id) => !before[i].includes(id)).map((id) => ({ id, severity: ratings.get(id.replace('BIT-node-', 'CVE-')) })),
      command: c.command,
      requested: true,
      usedBy: [],
      upgrade,
      notes: upgrade && installed ? [`${c.to} is already installed, so open a new terminal and run "node -v"; you only need this if it isn't ${c.to}`] : [],
      after: [
        ...(upgrade && !installed ? [/^(mise|volta) /.test(upgrade) ? stays : `switch to ${c.to}; ${stays}`] : []),
        ...(c.command === 'active' && !upgrade.includes('--reinstall-packages-from') ? ['reinstall your global npm packages, because they stay with the old Node'] : []),
      ],
      howTo: upgrade ? undefined : `use whatever installed it in ${home}`,
    }
  })
  return { packages, warnings }
}

/** Names and versions npm would accept. Anything else is a broken file, or an attempt to fake our output. */
export const isPackage = (name: unknown, version: unknown) =>
  typeof name === 'string' && typeof version === 'string' && /^(@[\w.~-]+\/)?[\w.~-]+$/.test(name) && /^\d+\.\d+\.\d+[\w.+-]*$/.test(version)

export function checked(name: string, version: string, dev: boolean): Dep {
  if (!isPackage(name, version)) throw new Error('its lockfile has a package name or version that npm would never write')
  return { name, version, dev }
}

/** Global packages and everything bundled inside them. Linked local projects are left out. */
export function readTools(root: string): Tool[] {
  const children = (dir: string): string[] =>
    (existsSync(dir) ? readdirSync(dir) : [])
      .filter((name) => !name.startsWith('.'))
      .flatMap((name) => (name.startsWith('@') ? readdirSync(join(dir, name)).map((sub) => join(dir, name, sub)) : [join(dir, name)]))
      .filter((path) => lstatSync(path).isDirectory())
  const read = (path: string): Dep[] => {
    try {
      const { name, version } = JSON.parse(readFileSync(join(path, 'package.json'), 'utf8')) as Partial<Dep>
      return name && version && isPackage(name, version) ? [{ name, version }] : []
    } catch {
      return []
    }
  }
  const nested = (path: string): Dep[] => children(join(path, 'node_modules')).flatMap((child) => [...read(child), ...nested(child)])
  return children(root).flatMap((path) => read(path).map((tool) => ({ ...tool, deps: nested(path) })))
}

type Lock = { packages: Record<string, { name?: string; version?: string }> }

/** Compares versions the way npm does: 2.0.0-beta.1 comes before 2.0.0. */
export function isNewer(a: string, b: string): boolean {
  const [[coreA, preA], [coreB, preB]] = [a, b].map((v) => /^([^-+]*)(?:-([^+]*))?/.exec(v)!.slice(1))
  const compare = (x: string, y: string) => x.localeCompare(y, 'en', { numeric: true })
  return (compare(coreA, coreB) || (preA && preB ? compare(preA, preB) : Number(!preA) - Number(!preB))) > 0
}

/** What installing the newest version would really put on disk. Runs no package code. */
async function resolveLatest({ name, version }: Dep): Promise<Tool> {
  // npm records paths wrongly under macOS's /var symlink, hence the real path.
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'fixfirst-')))
  try {
    // npm doesn't record where a global tool came from, so a private one can share its name with a stranger's.
    const published = JSON.parse(await run('npm', ['view', name, 'versions', '--json'], { cwd: dir })) as string | string[]
    if (![published].flat().includes(version)) throw new Error(`npm has no version ${version}, so yours may be a different package with the same name`)
    const args = ['install', `${name}@latest`, '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund', '--prefix', dir]
    await run('npm', args, { cwd: dir })
    const { packages } = JSON.parse(readFileSync(join(dir, 'package-lock.json'), 'utf8')) as Lock
    const all = Object.entries(packages).flatMap(([path, p]) =>
      path && p.version ? [{ path, name: p.name ?? path.split('node_modules/').at(-1)!, version: p.version }] : [],
    )
    const top = all.find((p) => p.path === `node_modules/${name}`)
    if (!top) throw new Error(`npm did not resolve ${name}`)
    return { name, version: top.version, deps: all.filter((p) => p !== top) }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

/** For each list of packages: every vulnerability id, and a package it was found in, shipped ones first. */
export async function vulnsIn(lists: Dep[][]): Promise<Map<string, Dep>[]> {
  const key = (d: Dep) => `${d.name}@${d.version}`
  const deps = [...new Map(lists.flat().map((d) => [key(d), d])).values()]
  const ids = await vulnIds(deps.map(({ name, version }) => ({ ecosystem: 'npm', name, version })))
  const byDep = new Map(deps.map((d, i) => [key(d), ids[i]]))
  return lists.map((list) => {
    const found = new Map<string, Dep>()
    for (const d of list) for (const id of byDep.get(key(d))!) if (!found.has(id) || (found.get(id)!.dev && !d.dev)) found.set(id, d)
    return found
  })
}

/** What an upgrade would bring in that isn't there now. */
export const newIn = (after: Map<string, Dep>, before: Map<string, Dep>) =>
  [...after].filter(([id]) => !before.has(id)).map(([id, d]) => ({ id, inside: `${d.name} ${d.version}` }))

export function malwareIn(after: Map<string, Dep>): { id: string; inside: string } | undefined {
  return newIn(after, new Map()).find((v) => isMalware(v.id))
}

export const PRIVATE_DEFAULT = "your npm settings use a private registry, so package names shouldn't be sent out"

/** Scopes you've pointed at a private registry never leave the machine. With a private default, nothing can. */
export async function npmRegistries(): Promise<{ isDefaultPublic: boolean; scopes: string[] }> {
  const config = JSON.parse(await run('npm', ['config', 'list', '--json'])) as Record<string, unknown>
  const scopes = Object.entries(config).flatMap(([key, url]) => (/^@.+:registry$/.test(key) && !isPublicRegistry(url) ? [`${key.split(':')[0]}/`] : []))
  return { isDefaultPublic: isPublicRegistry(config.registry), scopes }
}

/** pnpm has settings of its own, on top of npm's. */
export async function pnpmRegistries(): Promise<{ isDefaultPublic: boolean; scopes: string[] }> {
  type Config = { registry?: string; registries?: Record<string, string | { scopes?: string[] }> }
  const text = await run('pnpm', ['config', 'list', '--json']).catch((error: Error) => {
    if (isToolMissing(error)) return '{}'
    throw error
  })
  const { registry, registries = {}, ...rest } = JSON.parse(text) as Config
  // Older versions map a scope to its address; newer ones map an address to its scopes, with "@" for the default.
  const all = Object.entries(registries).flatMap(([key, value]) => (typeof value === 'string' ? [[key, value]] : (value.scopes ?? []).map((scope) => [scope, key])))
  // pnpm 10 lists them the way npm does.
  for (const [key, url] of Object.entries(rest)) if (/^@.+:registry$/.test(key)) all.push([key.split(':')[0], String(url)])
  const isDefault = (scope: string) => scope === 'default' || scope === '@'
  const hidden = all.filter(([, url]) => !isPublicRegistry(url)).map(([scope]) => scope)
  return { isDefaultPublic: (!registry || isPublicRegistry(registry)) && !hidden.some(isDefault), scopes: hidden.map((scope) => `${scope}/`) }
}

export async function scanNpm(): Promise<{ packages: Package[]; notScanned: string[]; warnings: Warning[]; failed: boolean }> {
  const [root, { isDefaultPublic, scopes }] = await Promise.all([run('npm', ['root', '-g']), npmRegistries()])
  if (!isDefaultPublic) throw new Error(PRIVATE_DEFAULT)
  const isPrivate = (d: Dep) => scopes.some((scope) => d.name.startsWith(scope))
  const all = readTools(root.trim())
  const tools = all.filter((t) => !isPrivate(t)).map((t) => ({ ...t, deps: t.deps.filter((d) => !isPrivate(d)) }))

  const before = await vulnsIn(tools.map((t) => [t, ...t.deps]))
  const hit = tools.flatMap((tool, i) => (before[i].size > 0 ? [{ tool, vulns: before[i] }] : []))
  const warnings: Warning[] = []
  let failed = false
  const latest = await Promise.all(
    hit.map(({ tool }) =>
      resolveLatest(tool).catch((error: Error) => {
        failed ||= isLookupFailure(error)
        warnings.push({ name: tool.name, text: ` was checked, but the upgrade couldn't be tested: ${whyNot(error, 'npm')}` })
        return null
      }),
    ),
  )
  const resolved = latest.filter((t) => t !== null)
  const after = new Map((await vulnsIn(resolved.map((t) => [t, ...t.deps]))).map((ids, i) => [resolved[i].name, ids]))

  const packages = hit.map(({ tool, vulns }, i): Package => {
    const target = latest[i]
    const adds = target ? newIn(after.get(tool.name)!, vulns) : []
    const bad = target && malwareIn(after.get(tool.name)!)
    if (bad) warnings.push(`Don't upgrade ${tool.name} to ${target!.version}: that would install ${bad.inside}, which is listed as malicious (${bad.id})`)
    const to = target && !bad && isNewer(target.version, tool.version) ? target.version : null
    return {
      name: tool.name,
      from: tool.version,
      to,
      vulns: [...vulns].map(([id, d]): Vuln => ({ id, inside: d === tool ? undefined : `${d.name} ${d.version}`, fixed: to !== null && !after.get(tool.name)!.has(id) })),
      command: 'active',
      requested: true,
      usedBy: [],
      adds,
      upgrade: `npm install -g ${tool.name}@latest`,
      remove: `npm uninstall -g ${tool.name}`,
      untested: target === null,
      notes: [],
    }
  })
  return { packages, notScanned: all.filter(isPrivate).map((t) => t.name), warnings, failed }
}
