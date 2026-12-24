import { execFile } from 'node:child_process'
import { existsSync, lstatSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { delimiter, dirname, join } from 'node:path'
import { promisify } from 'node:util'
import { getJson, vulnIds, type Query } from './osv.ts'
import type { Package, Vuln } from './rank.ts'

const run = promisify(execFile)

type Release = { version: string; lts: string | false }
type Schedule = Record<string, { end: string }>
export type Dep = { name: string; version: string }
export type Tool = Dep & { deps: Dep[] }

/** Newest release of the same major, or the newest LTS once that major is out of support. */
export function nodeTarget(version: string, releases: Release[], schedule: Schedule, now: Date): string | null {
  const major = version.split('.')[0]
  const newestFirst = releases.toSorted((a, b) => b.version.slice(1).localeCompare(a.version.slice(1), 'en', { numeric: true }))
  const ended = Date.parse(schedule[`v${major}`]?.end) < now.getTime()
  const target = newestFirst.find((r) => (ended ? r.lts : r.version.startsWith(`v${major}.`)))?.version.slice(1)
  return target && target !== version ? target : null
}

export function nodeUpgrade(execPath: string, from: string, to: string): string {
  if (execPath.includes('/mise/installs/')) return `mise install node@${to}`
  if (execPath.includes('/.nvm/')) return `nvm install ${to} --reinstall-packages-from=${from}`
  if (execPath.includes('/fnm')) return `fnm install ${to}`
  if (execPath.includes('/.volta/')) return `volta install node@${to}`
  return ''
}

/** Every different Node your PATH leads to; the first is the one your shell runs. */
async function nodesOnPath(): Promise<{ execPath: string; version: string }[]> {
  const dirs = (process.env.PATH ?? '').split(delimiter).filter((dir) => dir && existsSync(join(dir, 'node')))
  const found = await Promise.all(
    // Ask each one, because version managers put a shim on PATH instead of Node itself.
    dirs.map((dir) =>
      run(join(dir, 'node'), ['-p', 'process.execPath + "\\n" + process.versions.node'], { timeout: 10_000 }).then(
        ({ stdout }) => stdout.trim().split('\n'),
        () => null,
      ),
    ),
  )
  const unique = new Map(found.flatMap((f) => (f ? [[f[0], { execPath: f[0], version: f[1] }] as const] : [])))
  return [...unique.values()]
}

export async function scanNode(now: Date): Promise<{ packages: Package[] }> {
  const [nodes, releases, schedule] = await Promise.all([
    nodesOnPath(),
    getJson<Release[]>('https://nodejs.org/dist/index.json'),
    getJson<Schedule>('https://raw.githubusercontent.com/nodejs/Release/main/schedule.json'),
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
    const home = dirname(dirname(c.execPath)).replace(homedir(), '~')
    const upgrade = c.to ? nodeUpgrade(c.execPath, c.version, c.to) : ''
    return {
      name: c.command === 'active' ? 'Node.js' : `Node.js in ${home}`,
      from: c.version,
      to: c.to,
      vulns: before[i].map((id) => ({ id, fixed: !after[i].includes(id) })),
      command: c.command,
      requested: true,
      usedBy: [],
      upgrade,
      notes: [
        ...(upgrade ? [] : [`update it with whatever installed it in ${home}`]),
        ...(c.command === 'active' && !upgrade.startsWith('nvm') ? ['your global npm packages stay with the old Node, so reinstall them on the new one'] : []),
      ],
    }
  })
  return { packages }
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
      return name && version ? [{ name, version }] : []
    } catch {
      return []
    }
  }
  const nested = (path: string): Dep[] => children(join(path, 'node_modules')).flatMap((child) => [...read(child), ...nested(child)])
  return children(root).flatMap((path) => read(path).map((tool) => ({ ...tool, deps: nested(path) })))
}

type Lock = { packages: Record<string, { name?: string; version?: string }> }

/** What installing the newest version would really put on disk. Runs no package code. */
async function resolveLatest(name: string): Promise<Tool> {
  // npm records paths wrongly under macOS's /var symlink, hence the real path.
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'fixfirst-')))
  try {
    const args = ['install', `${name}@latest`, '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund', '--prefix', dir]
    await run('npm', args, { cwd: dir, timeout: 60_000 })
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

async function vulnsIn(tools: Tool[]): Promise<Map<string, string | undefined>[]> {
  const deps = [...new Map(tools.flatMap((t) => [t, ...t.deps]).map((d) => [`${d.name}@${d.version}`, d])).values()]
  const ids = await vulnIds(deps.map(({ name, version }) => ({ ecosystem: 'npm', name, version })))
  const byDep = new Map(deps.map((d, i) => [`${d.name}@${d.version}`, ids[i]]))
  return tools.map((tool) => {
    const found = new Map<string, string | undefined>()
    for (const d of [tool, ...tool.deps]) {
      for (const id of byDep.get(`${d.name}@${d.version}`)!) if (!found.has(id)) found.set(id, d === tool ? undefined : `${d.name} ${d.version}`)
    }
    return found
  })
}

export async function scanNpm(): Promise<{ packages: Package[]; notScanned: string[]; warnings: string[] }> {
  const [root, config] = await Promise.all([run('npm', ['root', '-g']), run('npm', ['config', 'list', '--json'])])
  // Packages from a private registry are nobody else's business, so their names never leave the machine.
  const privateScopes = Object.keys(JSON.parse(config.stdout) as object).flatMap((key) => (/^@.+:registry$/.test(key) ? [`${key.split(':')[0]}/`] : []))
  const isPrivate = (d: Dep) => privateScopes.some((scope) => d.name.startsWith(scope))
  const all = readTools(root.stdout.trim())
  const tools = all.filter((t) => !isPrivate(t)).map((t) => ({ ...t, deps: t.deps.filter((d) => !isPrivate(d)) }))

  const before = await vulnsIn(tools)
  const hit = tools.flatMap((tool, i) => (before[i].size > 0 ? [{ tool, vulns: before[i] }] : []))
  const warnings: string[] = []
  const latest = await Promise.all(
    hit.map(({ tool }) =>
      resolveLatest(tool.name).catch(() => {
        warnings.push(`Couldn't work out what upgrading ${tool.name} would install, so it's listed as having no upgrade.`)
        return null
      }),
    ),
  )
  const resolved = latest.filter((t) => t !== null)
  const after = new Map((await vulnsIn(resolved)).map((ids, i) => [resolved[i].name, ids]))

  const packages = hit.map(({ tool, vulns }, i): Package => {
    const target = latest[i]
    const to = target && target.version !== tool.version ? target.version : null
    return {
      name: tool.name,
      from: tool.version,
      to,
      vulns: [...vulns].map(([id, inside]): Vuln => ({ id, inside, fixed: to !== null && !after.get(tool.name)!.has(id) })),
      command: 'active',
      requested: true,
      usedBy: [],
      upgrade: `npm install -g ${tool.name}@latest`,
      notes: [],
    }
  })
  return { packages, notScanned: all.filter(isPrivate).map((t) => t.name), warnings }
}
