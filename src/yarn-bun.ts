import { readdirSync } from 'node:fs'
import { join } from 'node:path'
import { checked } from './node.ts'
import type { Lock, Manifest } from './projects.ts'
import { isPublicRegistry } from './run.ts'

type Entry = { keys: string[]; fields: Record<string, string>; deps: string[] }

/** Everything the given packages bring in. Null when a link can't be followed, so nothing is called development-only by mistake. */
function reach(roots: string[], next: (key: string) => string[] | undefined): Set<string> | null {
  const seen = new Set<string>()
  const queue = [...roots]
  for (let key = queue.pop(); key; key = queue.pop()) {
    if (seen.has(key)) continue
    const deps = next(key)
    if (!deps) return null
    seen.add(key)
    queue.push(...deps)
  }
  return seen
}

const unquote = (s: string) => s.replace(/^"(.*)"$/, '$1')
/** Yarn 2 and newer write "npm:^1.0.0", but older ones leave out the "npm:". */
const wanted = (name: string, range: string, isModern: boolean) => `${name}@${isModern && !/^[a-z]+:/i.test(range) ? 'npm:' : ''}${range}`

/** Classic and modern lockfiles share this shape: names, then fields two spaces in, then dependencies four spaces in. */
function yarnEntries(text: string, isModern: boolean): Entry[] {
  // A very long name goes on a line of its own, as "? name" and then ":".
  const blocks = text.replace(/^\? (.+)\n:/gm, '$1:\n').split(/^(?=[^\s#])/m).filter((b) => /^[^\s#]/.test(b))
  return blocks.map((block) => {
    const [heading, ...lines] = block.trimEnd().split('\n')
    if (!heading.endsWith(':')) throw new Error("its yarn.lock isn't something Yarn would write; it may have a merge conflict")
    const keys = [...heading.slice(0, -1).matchAll(/"([^"]*)"|[^",\s][^",]*/g)].flatMap(([bare, quoted]) => (quoted ?? bare).split(', '))
    const entry: Entry = { keys, fields: {}, deps: [] }
    let section = ''
    for (const line of lines) {
      const heading = /^ {2}(\w+):$/.exec(line)
      if (heading) section = heading[1]
      const field = /^ {2}(\w+):? (.+)$/.exec(line)
      if (field) entry.fields[field[1]] = unquote(field[2])
      const dep = /^ {4}("[^"]+"|[^\s":]+):? (.+)$/.exec(line)
      if (dep && /^(optionalD|d)ependencies$/.test(section)) entry.deps.push(wanted(unquote(dep[1]), unquote(dep[2]), isModern))
    }
    return entry
  })
}

export const isModernYarn = (lock: string) => /^__metadata:/m.test(lock)

/** Folders that classic Yarn's workspace patterns stand for. Its lockfile doesn't list them. */
function workspaceFolders(dir: string, patterns: string[]): string[] {
  const expand = (at: string, [part, ...rest]: string[]): string[] => {
    if (part === undefined) return [at]
    if (part !== '*') return expand(join(at, part), rest)
    const folders = readdirSync(join(dir, at), { withFileTypes: true }).filter((e) => e.isDirectory() && !e.name.startsWith('.') && e.name !== 'node_modules')
    return folders.flatMap((e) => expand(join(at, e.name), rest))
  }
  return patterns.flatMap((pattern) => {
    const parts = pattern.split('/').filter((part) => part && part !== '.')
    if (pattern.startsWith('/') || parts.some((part) => part === '..' || (part !== '*' && /[*?{}()[\]!]/.test(part)))) throw new Error(`it has a workspace pattern fixfirst can't follow: ${pattern}`)
    return expand('', parts)
  })
}

export const workspacePatterns = ({ workspaces }: Manifest): string[] => {
  const list = Array.isArray(workspaces) ? workspaces : ((workspaces as { packages?: unknown } | undefined)?.packages ?? [])
  return Array.isArray(list) ? list.filter((p) => typeof p === 'string') : []
}

/** Public packages in a yarn.lock, and the names of the rest. The lockfile doesn't say what's development-only, so the package.json files have to. */
export function readYarnLock(text: string, dir: string, manifestOf: (folder: string) => Manifest | null): Lock {
  const lock = text.replace(/\r\n?/g, '\n')
  const isModern = isModernYarn(lock)
  const entries = yarnEntries(lock, isModern).filter((e) => e.keys[0] !== '__metadata')
  const byKey = new Map(entries.flatMap((e) => e.keys.map((key) => [key, e] as const)))
  const workspace = (e: Entry) => /@workspace:(.+)$/.exec(e.fields.resolution ?? '')?.[1]
  const members = isModern
    ? entries.flatMap((e) => workspace(e) ?? []).filter((path) => path !== '.')
    : workspaceFolders(dir, workspacePatterns(manifestOf('.') ?? {})).filter((path) => manifestOf(path))

  const manifests = ['.', ...members].map(manifestOf)
  const names = new Set(manifests.map((m) => m?.name))
  const asked = (groups: (object | undefined)[]) =>
    groups.flatMap((group) => Object.entries(group ?? {})).filter(([name, range]) => !names.has(name) && !/^(workspace|link|portal):/.test(range)).map(([name, range]) => wanted(name, range, isModern))
  const shippedRoots = manifests.flatMap((m) => asked([m?.dependencies, m?.optionalDependencies]))
  const shipped = manifests.includes(null) ? null : reach(shippedRoots, (key) => byKey.get(key)?.deps)
  const shippedEntries = shipped && new Set([...shipped].map((key) => byKey.get(key)))

  const result: Lock = { deps: [], direct: new Set(), members, skipped: [] }
  const versionOf = new Map<Entry, string>()
  for (const e of entries) {
    const { version, resolved, resolution } = e.fields
    let name: string | undefined
    let isPublic: boolean
    if (isModern) {
      // Yarn's patches list the original package too, so that's the one to check.
      if (workspace(e) !== undefined || /^@?[^@]+@patch:/.test(resolution ?? '')) continue
      const [, found, exact, archive] = /^(@?[^@]+)@npm:([^:]+)(?:::__archiveUrl=(.+))?$/.exec(resolution ?? '') ?? []
      name = found ?? /^@?[^@]+/.exec(e.keys[0])?.[0]
      isPublic = found !== undefined && exact === version && (!archive || isPublicRegistry(decodeURIComponent(archive)))
    } else {
      // "nickname@npm:real-name@^1.0.0"
      name = /^@?[^@]+@npm:(@?[^@]+)/.exec(e.keys[0])?.[1] ?? /^@?[^@]+/.exec(e.keys[0])?.[0]
      isPublic = isPublicRegistry(resolved)
    }
    if (!name || !version || !isPublic) {
      result.skipped.push(name ?? e.keys[0])
      continue
    }
    result.deps.push(checked(name, version, shippedEntries !== null && !shippedEntries.has(e)))
    versionOf.set(e, `${name}@${version}`)
  }
  // Classic Yarn only moves the root's own packages by name.
  for (const m of isModern ? manifests : [manifests[0]]) {
    for (const key of asked([m?.dependencies, m?.devDependencies, m?.optionalDependencies])) {
      const found = versionOf.get(byKey.get(key)!)
      if (found) result.direct.add(found)
    }
  }
  return result
}

/** bun.lock is JSON, plus commas before closing brackets. */
const parseBunLock = (text: string) => JSON.parse(text.replace(/("(?:[^"\\]|\\.)*")|,(?=\s*[\]}])/g, '$1')) as {
  workspaces?: Record<string, Manifest>
  packages?: Record<string, [string, unknown?, { dependencies?: object; optionalDependencies?: object }?, unknown?]>
}

/** Public packages in a bun.lock, and the names of the rest. */
export function readBunLock(text: string): Lock {
  const { workspaces = {}, packages } = parseBunLock(text)
  if (!packages) throw new Error('its bun.lock has no list of packages')
  const result: Lock = { deps: [], direct: new Set(), members: Object.keys(workspaces).filter(Boolean), skipped: [] }

  // A key is where the package sits: "a/b" is the copy of b that only a uses. Otherwise it's the one further up.
  const find = (from: string, name: string): string | undefined => {
    const parts = from.match(/@[^/]+\/[^/]+|[^/]+/g) ?? []
    for (let n = parts.length; n >= 0; n--) {
      const key = [...parts.slice(0, n), name].join('/')
      if (Object.hasOwn(packages, key)) return key
    }
    return undefined
  }
  const asked = (from: string, groups: (object | undefined)[]) => groups.flatMap((group) => Object.keys(group ?? {})).map((name) => find(from, name) ?? name)
  const from = (path: string, w: Manifest) => (path ? String(w.name) : '')
  const isWorkspace = (key: string) => /@workspace:/.test(packages[key]?.[0] ?? '')
  const roots = Object.entries(workspaces).flatMap(([path, w]) => asked(from(path, w), [w.dependencies, w.optionalDependencies]))
  const shipped = reach(roots, (key) => {
    if (!Object.hasOwn(packages, key)) return undefined
    return isWorkspace(key) ? [] : asked(key, [packages[key][2]?.dependencies, packages[key][2]?.optionalDependencies])
  })

  const versionOf = new Map<string, string>()
  for (const [key, entry] of Object.entries(packages)) {
    if (!Array.isArray(entry) || typeof entry[0] !== 'string') throw new Error("its bun.lock has something fixfirst can't read")
    if (isWorkspace(key)) continue
    const [, name, version] = /^(@?[^@]+)@(\d+\.\d+\.\d+[^:/]*)$/.exec(entry[0]) ?? []
    if (!name || entry.length !== 4 || (entry[1] !== '' && !isPublicRegistry(entry[1]))) {
      result.skipped.push(/^@?[^@]+/.exec(entry[0])?.[0] ?? key)
      continue
    }
    result.deps.push(checked(name, version, shipped !== null && !shipped.has(key)))
    versionOf.set(key, `${name}@${version}`)
  }
  for (const [path, w] of Object.entries(workspaces)) {
    for (const key of asked(from(path, w), [w.dependencies, w.devDependencies, w.optionalDependencies])) if (versionOf.has(key)) result.direct.add(versionOf.get(key)!)
  }
  return result
}
