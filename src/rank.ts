import { SEVERITIES, severityV4, type Severity } from './cvss.ts'

export type OsvRecord = {
  id: string
  aliases?: string[]
  summary?: string
  details?: string
  published?: string
  severity?: { type: string; score: string }[]
  database_specific?: { severity?: string }
  affected?: { versions?: string[]; ranges?: { events: { fixed?: string }[] }[] }[]
}
export type Vuln = {
  id: string
  /** Does the upgrade clear it? */
  fixed: boolean
  severity?: string
  summary?: string | null
  aliases?: string[]
  /** The bundled dependency it is in, when it isn't in the package itself. */
  inside?: string
  /** Only in a project's development dependencies. */
  dev?: boolean
}
/** active: your shell runs this copy. shadowed: your shell runs another copy. none: no command on PATH. */
export type Command = 'active' | 'shadowed' | 'none'
export type Package = {
  name: string
  /** One of your projects, rather than something installed. It has no version of its own. */
  project?: boolean
  from: string
  /** null when there is nothing newer. */
  to: string | null
  vulns: Vuln[]
  command: Command
  requested: boolean
  usedBy: string[]
  /** Vulnerabilities the upgrade would bring in. */
  adds?: { id: string; severity?: string; inside?: string }[]
  upgrade: string
  /** The command that uninstalls it, when there is one. */
  remove?: string
  /** The newer version couldn't be tried, so there may be a fix we don't know of. */
  untested?: boolean
  /** Other projects with the very same lockfile. */
  copies?: string[]
  /** What to know or do before upgrading. */
  notes: string[]
  /** What to do afterwards. */
  after?: string[]
  /** How to upgrade, in words, when there is no command for it. */
  howTo?: string
}
export type Known = {
  records: Map<string, OsvRecord>
  /** CVE id to the product CISA saw it exploited in, which may not be this package. */
  exploited: Map<string, string>
  now: Date
}
export type Fix = Omit<Package, 'vulns' | 'to' | 'adds' | 'remove' | 'untested' | 'copies'> & {
  to: string
  adds: { id: string; severity: Severity }[]
  severity: Severity
  exploitedIn: string | null
  fixes: string[]
  remaining: string[]
  /** The dependencies the remaining ones are in. */
  remainingIn: string[]
  worst: string | null
  worstId: string
  /** How many of the fixed ones are only in development dependencies. */
  devFixes: number
  /** True when the worst ones are all development-only. */
  devOnly: boolean
  daysKnown: number | null
}
export type Unfixed = { name: string; version: string; severity: Severity; exploitedIn: string | null; ids: string[]; /** the dependencies they are in */ in: string[]; upgradeWontHelp: boolean; untested: boolean }
/** Something already installed, or in a project's lockfile, that is listed as malicious. */
export type Malware = { name: string; /** the malicious packages */ packages: string[]; ids: string[]; copies: string[]; /** does the upgrade clear it? */ cleared: boolean; command: string }

/** OSV's MAL- ids mark packages that are malicious, not just vulnerable. */
export const isMalware = (id: string) => id.startsWith('MAL-')

const level = (s: Severity) => SEVERITIES.indexOf(s)

function severityOf(v: Vuln, record?: OsvRecord): Severity {
  if (isMalware(v.id)) return 'CRITICAL' // these carry no rating
  for (const text of [v.severity, record?.database_specific?.severity]) {
    const name = text?.toUpperCase().replace('MODERATE', 'MEDIUM')
    const known = SEVERITIES.find((s) => s === name)
    if (known && known !== 'UNKNOWN') return known
  }
  const v4 = record?.severity?.find((s) => s.type === 'CVSS_V4')
  return v4 ? severityV4(v4.score) : 'UNKNOWN'
}

function titleOf(v: Vuln, project: boolean | undefined, record?: OsvRecord): string | null {
  const title = v.summary || record?.summary || record?.details?.split(/\n|(?<=\.)\s/)[0]
  if (!title) return null
  const short = title.length > 160 ? `${title.slice(0, 159)}…` : title
  return v.inside ? `${short} (in ${v.inside}${project ? '' : ', which it bundles'})` : short
}

// shortcut: reads the advisory title, since OSV has no platform field for these; revisit if it does
const isWindowsOnly = (title: string | null) => /\bon Windows\b/i.test(title ?? '') && !/mac|linux|unix|platforms/i.test(title ?? '')

export function isMajorJump(from: string, to: string): boolean {
  const [a, b] = [from.split('.'), to.split('.')]
  return a[0] !== b[0] || (a[0] === '0' && a[1] !== b[1])
}

function exposure(f: Fix): number {
  if (f.project) return f.devOnly ? 0 : 2
  if (f.command === 'active') return 2
  return f.requested || f.usedBy.length > 0 ? 1 : 0
}

export function rank(packages: Package[], { records, exploited, now }: Known): { fixes: Fix[]; unfixed: Unfixed[]; windowsOnly: string[]; malware: Malware[] } {
  const fixes: Fix[] = []
  const unfixed: Unfixed[] = []
  const windowsOnly: string[] = []
  const malware: Malware[] = []

  for (const { vulns: raw, adds = [], to, remove = '', untested = false, copies = [], ...pkg } of packages) {
    const all = raw.map((v) => {
      const record = records.get(v.id)
      const ids = [v.id, ...(v.aliases ?? []), ...(record?.aliases ?? [])]
      return {
        id: v.id,
        fixed: v.fixed,
        inside: v.inside,
        dev: v.dev === true,
        title: titleOf(v, pkg.project, record),
        severity: severityOf(v, record),
        exploitedIn: ids.map((id) => exploited.get(id)).find(Boolean) ?? null,
        published: record?.published,
      }
    })
    const malicious = all.filter((v) => isMalware(v.id))
    if (malicious.length > 0) {
      const cleared = to !== null && malicious.every((v) => v.fixed)
      malware.push({
        name: pkg.name,
        packages: [...new Set(malicious.map((v) => v.inside ?? `${pkg.name} ${pkg.from}`))],
        ids: malicious.map((v) => v.id),
        copies,
        cleared,
        command: cleared ? pkg.upgrade : remove,
      })
    }
    const isIgnored = (v: (typeof all)[number]) => !isMalware(v.id) && isWindowsOnly(v.title)
    windowsOnly.push(...all.filter(isIgnored).map((v) => v.id))
    const vulns = all
      .filter((v) => !isIgnored(v))
      .sort((a, b) => Number(!!b.exploitedIn) - Number(!!a.exploitedIn) || level(b.severity) - level(a.severity) || Number(a.dev) - Number(b.dev))
    const maxSeverity = (vs: typeof vulns) => vs.reduce<Severity>((max, v) => (level(v.severity) > level(max) ? v.severity : max), 'UNKNOWN')
    const inside = (vs: typeof vulns) => [...new Set(vs.flatMap((v) => v.inside ?? []))]
    const cleared = vulns.filter((v) => v.fixed)
    const left = vulns.filter((v) => !v.fixed)

    if (to !== null && cleared.length > 0) {
      const dates = cleared.flatMap((v) => (v.published ? [Date.parse(v.published)] : []))
      fixes.push({
        ...pkg,
        to,
        adds: adds
          .map((v) => ({ id: v.id, severity: severityOf({ ...v, fixed: false }, records.get(v.id)), title: records.get(v.id)?.summary ?? null }))
          .filter((v) => !isWindowsOnly(v.title))
          .map(({ id, severity }) => ({ id, severity }))
          .sort((a, b) => level(b.severity) - level(a.severity)),
        notes: [...(isMajorJump(pkg.from, to) ? [`major version jump (${pkg.from} → ${to}), so check its release notes`] : []), ...pkg.notes],
        severity: maxSeverity(cleared),
        exploitedIn: cleared[0].exploitedIn,
        fixes: cleared.map((v) => v.id),
        remaining: left.map((v) => v.id),
        remainingIn: inside(left),
        worst: cleared[0].title,
        worstId: cleared[0].id,
        devFixes: cleared.filter((v) => v.dev).length,
        devOnly: cleared[0].dev,
        daysKnown: dates.length ? Math.floor((now.getTime() - Math.min(...dates)) / 86_400_000) : null,
      })
    }
    if (left.length > 0) {
      unfixed.push({
        name: pkg.name,
        version: pkg.from,
        severity: maxSeverity(left),
        exploitedIn: left[0].exploitedIn,
        ids: left.map((v) => v.id),
        in: inside(left),
        upgradeWontHelp: to !== null && cleared.length === 0,
        untested,
      })
    }
  }

  fixes.sort(
    (a, b) =>
      Number(!!b.exploitedIn) - Number(!!a.exploitedIn) ||
      level(b.severity) - level(a.severity) ||
      exposure(b) - exposure(a) ||
      (b.daysKnown ?? 0) - (a.daysKnown ?? 0),
  )
  unfixed.sort((a, b) => Number(!!b.exploitedIn) - Number(!!a.exploitedIn) || level(b.severity) - level(a.severity))
  return { fixes, unfixed, windowsOnly, malware }
}
