import { createHash } from 'node:crypto'
import { accessSync, constants, existsSync, mkdtempSync, readdirSync, readFileSync, readlinkSync, realpathSync, rmSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { run, safeEnv } from './run.ts'

export type Skill = {
  name: string
  /** GitHub "owner/name"; undefined when nothing records where it came from. */
  repo?: string
  /** Its folder in that repository; '' for the root. */
  folder: string
  /** Branch or tag it follows. */
  ref: string
  commit?: string
  /** Git's fingerprint of the folder, saved at install. Plugins don't have one. */
  savedHash?: string
  localHash?: string
  /** The commit a plugin marketplace says to use. */
  pinned?: string
  blocked?: string
  runsCode: boolean
}
export type Source = { state: 'ok' | 'gone' | 'archived' | 'unchecked'; head?: string; /** folder to git fingerprint, by ref */ trees: Map<string, Map<string, string>>; archivedUnknown?: boolean }
type Group = { repo: string; names: string[]; link: string }
export type Review = {
  total: number
  blocked: { name: string; reason: string }[]
  edited: string[]
  newer: Group[]
  gone: (Group & { why: string })[]
  unknown: string[]
  unchecked: string[]
  /** Repositories GitHub wouldn't tell us the archived state of. */
  archivedUnknown: number
  runsCode: string[]
}

const IGNORED = new Set(['.DS_Store', '__pycache__', 'node_modules', '.git'])
const isRepo = (s: unknown): s is string => typeof s === 'string' && /^[\w.-]+\/[\w.-]+$/.test(s) && !s.includes('..')
const repoFromUrl = (url = '') => /^https:\/\/github\.com\/([\w.-]+\/[\w.-]+?)(?:\.git)?\/?$/.exec(url)?.[1]
const cleanFolder = (path: string) => path.replace(/^\.\//, '').replace(/\/$/, '').replace(/^\.$/, '')

/** The same fingerprint git gives a folder, so it can be compared with GitHub's. */
export function treeHash(dir: string): string {
  const sha = (type: string, body: Buffer) => createHash('sha1').update(`${type} ${body.length}\0`).update(body).digest()
  const tree = (path: string): Buffer => {
    const entries = readdirSync(path, { withFileTypes: true }).flatMap((e) => {
      if (IGNORED.has(e.name)) return []
      const full = join(path, e.name)
      if (e.isDirectory()) return [{ sort: Buffer.from(`${e.name}/`), mode: '40000', name: e.name, hash: tree(full) }]
      const mode = e.isSymbolicLink() ? '120000' : isExecutable(full) ? '100755' : '100644'
      const body = e.isSymbolicLink() ? Buffer.from(readlinkSync(full)) : readFileSync(full)
      return [{ sort: Buffer.from(e.name), mode, name: e.name, hash: sha('blob', body) }]
    })
    entries.sort((a, b) => Buffer.compare(a.sort, b.sort))
    return sha('tree', Buffer.concat(entries.flatMap((e) => [Buffer.from(`${e.mode} ${e.name}\0`), e.hash])))
  }
  return tree(dir).toString('hex')
}

function isExecutable(path: string): boolean {
  try {
    accessSync(path, constants.X_OK)
    return true
  } catch {
    return false
  }
}

function runsCode(dir: string): boolean {
  return readdirSync(dir, { withFileTypes: true }).some((e) => {
    if (IGNORED.has(e.name)) return false
    const full = join(dir, e.name)
    if (e.isDirectory()) return e.name === 'hooks' || runsCode(full)
    return e.name === '.mcp.json' || /\.(sh|bash|zsh|py|js|mjs|cjs|ts|rb|pl)$/.test(e.name) || (e.isFile() && isExecutable(full))
  })
}

function readJson<T>(path: string): T | null {
  return existsSync(path) ? (JSON.parse(readFileSync(path, 'utf8')) as T) : null
}

type SkillLock = { skills?: Record<string, { source?: string; sourceUrl?: string; sourceType?: string; skillPath?: string; skillFolderHash?: string; commit?: string; ref?: string }> }

export function findSkills(home: string): Skill[] {
  const state = process.env.XDG_STATE_HOME
  const lock = (state && readJson<SkillLock>(join(state, 'skills/.skill-lock.json'))) || readJson<SkillLock>(join(home, '.agents/.skill-lock.json'))
  const seen = new Set<string>()
  const skills: Skill[] = []
  for (const [folder, agent] of [['.agents', 'shared'], ['.claude', 'Claude Code'], ['.codex', 'Codex']]) {
    const root = join(home, folder, 'skills')
    if (!existsSync(root)) continue
    for (const name of readdirSync(root).filter((n) => !n.startsWith('.'))) {
      const path = join(root, name)
      // Agents link to one shared copy, so look at where the link leads.
      if (!existsSync(join(path, 'SKILL.md'))) continue
      const real = realpathSync(path)
      if (seen.has(real)) continue
      seen.add(real)
      const entry = lock?.skills?.[name] // some agents get their own copy instead of a link
      const repo = entry?.sourceType === 'github' ? (isRepo(entry.source) ? entry.source : repoFromUrl(entry.sourceUrl)) : undefined
      const saved = /^[0-9a-f]{40}$/.test(entry?.skillFolderHash ?? '') ? entry!.skillFolderHash : undefined
      skills.push({
        name: skills.some((s) => s.name === name) ? `${name} (${agent} copy)` : name,
        repo,
        folder: cleanFolder((entry?.skillPath ?? '').replace(/\/?SKILL\.md$/, '')),
        ref: entry?.ref ?? 'HEAD',
        commit: entry?.commit,
        savedHash: saved,
        localHash: saved && treeHash(real),
        runsCode: runsCode(real),
      })
    }
  }
  return [...skills, ...findPlugins(join(home, '.claude/plugins'))]
}

/** Plugins can start programs from their manifest alone, with no script in the folder. */
function declaresCommands(dir: string): boolean {
  const manifest = readJson<Record<string, unknown>>(join(dir, '.claude-plugin/plugin.json'))
  return ['mcpServers', 'lspServers', 'hooks'].some((key) => manifest?.[key])
}

type PluginSource = string | { source?: string; repo?: string; url?: string; path?: string; sha?: string; ref?: string }

function findPlugins(root: string): Skill[] {
  const installed = readJson<{ plugins?: Record<string, { installPath: string; gitCommitSha?: string }[]> }>(join(root, 'installed_plugins.json'))
  const markets = readJson<Record<string, { source?: { repo?: string; url?: string; ref?: string } }>>(join(root, 'known_marketplaces.json')) ?? {}
  const blocklist = readJson<{ plugins?: { plugin: string; reason?: string; text?: string }[] }>(join(root, 'blocklist.json'))
  return Object.entries(installed?.plugins ?? {}).flatMap(([id, installs]): Skill[] => {
    const install = installs.find((i) => existsSync(i.installPath))
    if (!install) return []
    const [name, market] = [id.slice(0, id.lastIndexOf('@')), id.slice(id.lastIndexOf('@') + 1)]
    const catalog = readJson<{ plugins?: { name: string; source: PluginSource }[] }>(join(root, 'marketplaces', market, '.claude-plugin/marketplace.json'))
    const source = catalog?.plugins?.find((p) => p.name === name)?.source
    const from = typeof source === 'string' ? { ...markets[market]?.source, path: source } : source
    const repo = isRepo(from?.repo) ? from.repo : repoFromUrl(from?.url)
    const block = blocklist?.plugins?.find((b) => b.plugin === id && b.reason !== 'just-a-test')
    return [
      {
        name: `${name} (plugin)`,
        repo,
        folder: cleanFolder(from?.path ?? ''),
        ref: from?.ref ?? 'HEAD',
        commit: install.gitCommitSha,
        pinned: typeof source === 'object' ? source.sha : undefined,
        blocked: block && (block.text || block.reason || 'no reason given'),
        runsCode: runsCode(install.installPath) || declaresCommands(install.installPath),
      },
    ]
  })
}

/** What to look at. Never says a skill is safe or that a newer one fixes anything. */
export function reviewSkills(skills: Skill[], sources: Map<string, Source>): Review {
  const review: Review = { total: skills.length, blocked: [], edited: [], newer: [], gone: [], unknown: [], unchecked: [], archivedUnknown: [...sources.values()].filter((s) => s.archivedUnknown).length, runsCode: skills.filter((s) => s.runsCode).map((s) => s.name) }
  const newer = new Map<string, Group>()
  const gone = new Map<string, Group & { why: string }>()
  const add = <G extends Group>(groups: Map<string, G>, key: string, group: G) => {
    const existing = groups.get(key)
    if (existing) existing.names.push(...group.names)
    else groups.set(key, group)
  }
  for (const s of skills) {
    if (s.blocked) review.blocked.push({ name: s.name, reason: s.blocked })
    if (s.savedHash && s.localHash !== s.savedHash) review.edited.push(s.name)
    if (!s.repo) {
      review.unknown.push(s.name)
      continue
    }
    const source = sources.get(s.repo)
    const url = `https://github.com/${s.repo}`
    if (!source || source.state === 'unchecked') {
      review.unchecked.push(s.name)
      continue
    }
    if (source.state !== 'ok') {
      const why = source.state === 'gone' ? "Couldn't be checked, because the repository is private or deleted" : 'No longer maintained, because the repository is archived'
      add(gone, s.repo, { repo: s.repo, names: [s.name], link: url, why })
      if (source.state === 'gone') continue
    }
    const latest = source.trees.get(s.ref)
    const old = s.savedHash ?? (s.commit && source.trees.get(s.commit)?.get(s.folder))
    let changed: boolean | null = null
    let to = s.pinned?.slice(0, 12) ?? s.ref
    if (s.pinned && s.commit) changed = s.pinned !== s.commit
    else if (!s.savedHash && !s.folder && s.commit && source.head) changed = s.commit !== source.head
    else if (latest && old) {
      if (latest.has(s.folder)) {
        changed = latest.get(s.folder) !== old
        // Installed from a tag, which never moves, so also look at what's current.
        const current = source.trees.get('HEAD')?.get(s.folder)
        if (!changed && s.savedHash && s.ref !== 'HEAD' && current) {
          changed = current !== old
          to = 'HEAD'
        }
      } else {
        add(gone, `${s.repo}/removed`, { repo: s.repo, names: [s.name], link: url, why: 'No longer in the repository it came from' })
        continue
      }
    }
    if (changed === null) review.unchecked.push(s.name)
    // One link per starting commit, because that's what the comparison is against.
    const since = s.commit?.slice(0, 12) ?? (s.ref !== to ? s.ref : null)
    if (changed) add(newer, `${s.repo}@${since}`, { repo: s.repo, names: [s.name], link: since ? `${url}/compare/${since}...${to}` : `${url}/commits` })
  }
  review.newer = [...newer.values()]
  review.gone = [...gone.values()]
  return review
}

/** Null when GitHub won't say, usually because of its limit of 60 requests an hour for people who aren't signed in. */
async function isArchived(repo: string): Promise<boolean | null> {
  const token = process.env.GITHUB_TOKEN ?? process.env.GH_TOKEN
  try {
    const res = await fetch(`https://api.github.com/repos/${repo}`, {
      headers: { accept: 'application/vnd.github+json', ...(token && { authorization: `Bearer ${token}` }) },
      signal: AbortSignal.timeout(20_000),
    })
    return res.ok ? ((await res.json()) as { archived: boolean }).archived : null
  } catch {
    return null
  }
}

/** Folder fingerprints at each ref. Uses git, which that hourly limit doesn't apply to, and downloads no file contents. */
async function lookUp(repo: string, skills: Skill[]): Promise<Source> {
  const source: Source = { state: 'unchecked', trees: new Map() }
  const url = `https://github.com/${repo}.git`
  const temp = mkdtempSync(join(tmpdir(), 'fixfirst-'))
  const git = async (...args: string[]) => {
    // No password prompts, and none of the user's own git settings or hooks.
    return run('git', args, { cwd: temp, env: { GIT_TERMINAL_PROMPT: '0', GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' } })
  }
  try {
    const archived = isArchived(repo)
    await git('init', '-q', '--bare')
    const refs = new Set(skills.filter((s) => !s.pinned).flatMap((s) => [s.ref, ...(s.savedHash ? ['HEAD'] : s.folder && s.commit ? [s.commit] : [])]))
    for (const ref of refs.size ? refs : ['HEAD']) {
      if (!/^\w[\w./-]*$/.test(ref)) continue
      await git('fetch', '-q', '--depth=1', '--filter=blob:none', url, ref)
      const [head, root] = (await git('rev-parse', 'FETCH_HEAD', 'FETCH_HEAD^{tree}')).trim().split('\n')
      source.head ??= head
      const folders = (await git('ls-tree', '-r', '-d', '-z', 'FETCH_HEAD')).split('\0').filter(Boolean)
      source.trees.set(ref, new Map([['', root], ...folders.map((line) => [line.split('\t')[1], line.split(/[ \t]/)[2]] as const)]))
    }
    source.state = 'ok'
    const isOld = await archived
    if (isOld) source.state = 'archived'
    source.archivedUnknown = isOld === null
  } catch (error) {
    // GitHub answers a missing repository by asking for a password.
    if (/not found|could not read Username|Authentication failed/i.test((error as { stderr?: string }).stderr ?? '')) source.state = 'gone'
  } finally {
    rmSync(temp, { recursive: true, force: true })
  }
  return source
}

export async function scanSkills(): Promise<Review> {
  const skills = findSkills(homedir())
  const byRepo = Map.groupBy(skills.filter((s) => s.repo), (s) => s.repo!)
  // Without Apple's developer tools, /usr/bin/git only opens a window asking to install them.
  const firstGit = safeEnv(process.env).PATH!.split(delimiter).map((dir) => join(dir, 'git')).find((path) => existsSync(path))
  const hasGit = firstGit && (firstGit !== '/usr/bin/git' || (await run('/usr/bin/xcode-select', ['-p']).then(() => true, () => false)))
  const queue = hasGit ? [...byRepo] : []
  const sources = new Map<string, Source>()
  const worker = async () => {
    for (let job = queue.pop(); job; job = queue.pop()) sources.set(job[0], await lookUp(...job))
  }
  await Promise.all(Array.from({ length: 6 }, worker))
  return reviewSkills(skills, sources)
}
