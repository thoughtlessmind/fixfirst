import { SEVERITIES, severityV4, type Severity } from './cvss.ts'

export type BrewVuln = { id: string; severity: string; summary: string | null; aliases?: string[] }
export type Finding = { formula: string; version: string; tag: string; vulnerabilities: BrewVuln[] }
export type OsvRecord = {
  id: string
  published?: string
  severity?: { type: string; score: string }[]
  affected?: { versions?: string[]; ranges?: { events: { fixed?: string }[] }[] }[]
}
/** active: your shell runs this copy. shadowed: your shell runs another copy. none: no command on PATH. */
export type Command = 'active' | 'shadowed' | 'none'
export type Formula = { latest?: string; pinned: boolean; requested: boolean; usedBy: string[]; command: Command }
export type Input = {
  findings: Finding[]
  formulae: Map<string, Formula>
  records: Map<string, OsvRecord>
  /** CVE id to the product CISA saw it exploited in, which may not be this package. */
  exploited: Map<string, string>
  now: Date
}
export type Fix = {
  formula: string
  from: string
  to: string
  severity: Severity
  exploitedIn: string | null
  fixes: string[]
  remaining: string[]
  worst: string | null
  daysKnown: number | null
  usedBy: string[]
  requested: boolean
  command: Command
  pinned: boolean
  majorJump: boolean
}
export type Unfixed = { formula: string; version: string; severity: Severity; exploitedIn: string | null; ids: string[]; upgradeWontHelp: boolean }

const level = (s: Severity) => SEVERITIES.indexOf(s)

function severityOf(v: BrewVuln, record?: OsvRecord): Severity {
  const known = SEVERITIES.find((s) => s === v.severity)
  if (known && known !== 'UNKNOWN') return known
  const v4 = record?.severity?.find((s) => s.type === 'CVSS_V4')
  return v4 ? severityV4(v4.score) : 'UNKNOWN'
}

/** Fixed only if OSV knows of a fix and does not list the new version as affected. */
function isFixedBy(newTag: string | null, record?: OsvRecord): boolean {
  const affected = record?.affected ?? []
  const hasFix = affected.some((a) => a.ranges?.some((r) => r.events.some((e) => e.fixed)))
  return newTag !== null && hasFix && !affected.some((a) => a.versions?.includes(newTag))
}

// shortcut: reads the advisory title, since OSV has no platform field for these; revisit if it does
export const isWindowsOnly = (v: BrewVuln) => /\bon Windows\.?$/i.test(v.summary ?? '')

export function isMajorJump(from: string, to: string): boolean {
  const [a, b] = [from.split('.'), to.split('.')]
  return a[0] !== b[0] || (a[0] === '0' && a[1] !== b[1])
}

function exposure(f: Fix): number {
  if (f.command === 'active') return 2
  return f.requested || f.usedBy.length > 0 ? 1 : 0
}

export function rank({ findings, formulae, records, exploited, now }: Input): { fixes: Fix[]; unfixed: Unfixed[]; windowsOnly: string[] } {
  const fixes: Fix[] = []
  const unfixed: Unfixed[] = []
  const windowsOnly = findings.flatMap((f) => f.vulnerabilities.filter(isWindowsOnly).map((v) => v.id))

  for (const { formula, version, tag, vulnerabilities } of findings) {
    const info = formulae.get(formula)
    // Homebrew's _1 suffix is its own rebuild number; upstream tags never carry it.
    const upstream = info?.latest?.replace(/_\d+$/, '')
    const newTag = upstream && tag.includes(version) ? tag.replace(version, upstream) : null

    const vulns = vulnerabilities
      .filter((v) => !isWindowsOnly(v))
      .map((v) => {
        const record = records.get(v.id)
        return {
          id: v.id,
          summary: v.summary,
          severity: severityOf(v, record),
          exploitedIn: [v.id, ...(v.aliases ?? [])].map((id) => exploited.get(id)).find(Boolean) ?? null,
          published: record?.published,
          fixed: isFixedBy(newTag, record),
        }
      })
      .sort((a, b) => Number(!!b.exploitedIn) - Number(!!a.exploitedIn) || level(b.severity) - level(a.severity))
    const cleared = vulns.filter((v) => v.fixed)
    const left = vulns.filter((v) => !v.fixed)

    if (info?.latest && cleared.length > 0) {
      const dates = cleared.flatMap((v) => (v.published ? [Date.parse(v.published)] : []))
      fixes.push({
        formula,
        from: version,
        to: info.latest,
        severity: cleared.reduce<Severity>((max, v) => (level(v.severity) > level(max) ? v.severity : max), 'UNKNOWN'),
        exploitedIn: cleared[0].exploitedIn,
        fixes: cleared.map((v) => v.id),
        remaining: left.map((v) => v.id),
        worst: cleared[0].summary,
        daysKnown: dates.length ? Math.floor((now.getTime() - Math.min(...dates)) / 86_400_000) : null,
        usedBy: info.usedBy,
        requested: info.requested,
        command: info.command,
        pinned: info.pinned,
        majorJump: isMajorJump(version, info.latest),
      })
    }
    if (left.length > 0) {
      unfixed.push({
        formula,
        version,
        severity: left.reduce<Severity>((max, v) => (level(v.severity) > level(max) ? v.severity : max), 'UNKNOWN'),
        exploitedIn: left[0].exploitedIn,
        ids: left.map((v) => v.id),
        upgradeWontHelp: Boolean(info?.latest) && cleared.length === 0,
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
  return { fixes, unfixed, windowsOnly }
}
