import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { isMalware, type OsvRecord, type Package } from './rank.ts'

/** Only ever in your home folder: a scanned project must not be able to hide its own problems. */
const FOLDER = join(homedir(), '.config/fixfirst')

export type Ignore = { id: string; /** only in this package or project */ place?: string }
export type Ignored = { name: string; id: string; exploited: boolean }
type Found = { name: string; id: string }
/** What each part of the scan found, the last time it finished. */
export type History = Record<string, { at: string; found: [name: string, id: string][] }>
export type Changes = { since: string; appeared: Found[]; gone: Found[] }

/** One per line: "CVE-2026-1234", or "CVE-2026-1234 in ~/code/shop". Anything after a # is a note. */
export function parseIgnores(text: string): { ignores: Ignore[]; bad: string[] } {
  const ignores: Ignore[] = []
  const bad: string[] = []
  for (const line of text.split(/\r?\n/).map((l) => l.replace(/(^|\s)#.*/, '').trim()).filter(Boolean)) {
    const [, id, place] = /^([a-z]+-[\w.:-]+)(?:\s+in\s+(.+))?$/i.exec(line) ?? []
    if (!id || isMalware(id.toUpperCase())) bad.push(line)
    else ignores.push({ id: id.toUpperCase(), place })
  }
  return { ignores, bad }
}

export function readIgnores(): { ignores: Ignore[]; bad: string[] } {
  const path = join(FOLDER, 'ignore')
  return parseIgnores(existsSync(path) ? readFileSync(path, 'utf8') : '')
}

/** Leaves out what you've chosen to ignore, by any of its ids. Never malware, whatever its other ids are. */
export function applyIgnores(packages: Package[], ignores: Ignore[], records: Map<string, OsvRecord>, exploited: Map<string, string>): { packages: Package[]; ignored: Ignored[] } {
  const ignored: Ignored[] = []
  const idsOf = (v: { id: string; aliases?: string[] }) => [v.id, ...(v.aliases ?? []), ...(records.get(v.id)?.aliases ?? [])]
  const isIgnored = (name: string, v: { id: string; aliases?: string[] }) =>
    !isMalware(v.id) && idsOf(v).some((id) => ignores.some((i) => i.id === id.toUpperCase() && (!i.place || i.place === name)))
  const kept = packages.map((p) => ({
    ...p,
    vulns: p.vulns.filter((v) => {
      if (!isIgnored(p.name, v)) return true
      ignored.push({ name: p.name, id: v.id, exploited: idsOf(v).some((id) => exploited.has(id)) })
      return false
    }),
    adds: p.adds?.filter((v) => !isIgnored(p.name, v)),
  }))
  return { packages: kept, ignored }
}

/** Compares only the parts that finished both times, so a failed or skipped part never looks like a fix. Null when there's nothing to compare with. */
export function compare(before: History, now: History): Changes | null {
  const parts = Object.keys(now).filter((part) => Object.hasOwn(before, part))
  if (parts.length === 0) return null
  const missingFrom = (a: History, b: History) =>
    parts.flatMap((part) => {
      const there = new Set(b[part].found.map((f) => f.join('\n')))
      return a[part].found.filter((f) => !there.has(f.join('\n'))).map(([name, id]) => ({ name, id }))
    })
  return { since: parts.map((part) => before[part].at).toSorted()[0], appeared: missingFrom(now, before), gone: missingFrom(before, now) }
}

const lastScan = join(FOLDER, 'last-scan.json')

export function readHistory(): History {
  try {
    const history = JSON.parse(readFileSync(lastScan, 'utf8')) as History
    const isValid = Object.values(history).every((part) => !Number.isNaN(Date.parse(part.at)) && part.found.every((f) => f.length === 2))
    return isValid ? history : {}
  } catch {
    return {} // the first scan, or a damaged file: either way there's nothing to compare with
  }
}

/** Written in one go, so stopping halfway can't damage it. Readable only by you, because it has your project folders in it. */
export function saveHistory(history: History) {
  mkdirSync(FOLDER, { recursive: true })
  const temp = `${lastScan}.${process.pid}`
  writeFileSync(temp, JSON.stringify(history), { mode: 0o600 })
  renameSync(temp, lastScan)
}
