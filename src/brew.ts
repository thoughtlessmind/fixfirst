import { existsSync, readdirSync, realpathSync } from 'node:fs'
import { delimiter, join, sep } from 'node:path'
import { osvRecords } from './osv.ts'
import type { Command, OsvRecord, Package } from './rank.ts'
import { run } from './run.ts'

export type Finding = {
  formula: string
  version: string
  tag: string
  vulnerabilities: { id: string; severity: string; summary: string | null; aliases?: string[] }[]
}
type Vulns = { findings: Finding[]; skipped_formulae: string[]; unscanned_formulae: Record<string, unknown> }
type Outdated = { formulae: { name: string; current_version: string; pinned: boolean }[] }
type Installed = {
  formulae: {
    name: string
    full_name: string
    installed: { installed_on_request: boolean; runtime_dependencies: { full_name: string }[] | null }[]
  }[]
}

async function brew<T>(...args: string[]): Promise<T> {
  // No auto-update: a scan must not change anything on the machine.
  const result = await run('brew', args, { timeout: 300_000, env: { HOMEBREW_NO_AUTO_UPDATE: '1' } }).catch((error) => error as Error & { stdout?: string; stderr?: string; code?: string })
  if (typeof result !== 'string' && result.code === 'ENOENT') throw result
  if (typeof result !== 'string' && /unknown command/i.test(result.stderr ?? '')) throw new Error('it needs Homebrew 7 or newer. Run "brew update", then try again')
  try {
    // `brew vulns` exits 1 when it finds something, so judge by the output instead.
    return JSON.parse(typeof result === 'string' ? result : (result.stdout ?? '')) as T
  } catch {
    throw new Error(`brew ${args.join(' ')} failed: ${(typeof result === 'string' ? '' : result.stderr?.trim() || result.message) || 'no JSON output'}`)
  }
}

/** Fixed only if OSV knows of a fix and does not list the new version as affected. */
export function isFixedBy({ tag, version }: Finding, latest: string | null, record?: OsvRecord): boolean {
  // Homebrew's _1 suffix is its own rebuild number; upstream tags never carry it.
  const newTag = latest && tag.includes(version) ? tag.replace(version, latest.replace(/_\d+$/, '')) : null
  const affected = record?.affected ?? []
  // Without a list of affected versions, there's no telling whether the new one is among them.
  const hasFix = affected.some((a) => a.ranges?.some((r) => r.events.some((e) => e.fixed))) && affected.every((a) => !a.ranges || a.versions?.length)
  return newTag !== null && hasFix && !affected.some((a) => a.versions?.includes(newTag))
}

export function commandState(formula: string, kegDir: string, path: string): Command {
  const bin = join(kegDir, 'bin')
  if (!existsSync(bin)) return 'none'
  const keg = realpathSync(kegDir) + sep
  let state: Command = 'none'
  const names = readdirSync(bin)
  // The command named after the package decides; `rbs` coming from Homebrew doesn't mean `ruby` does.
  const main = formula.replace(/@.*/, '')
  for (const name of names.includes(main) ? [main] : names) {
    const first = path.split(delimiter).find((dir) => dir && existsSync(join(dir, name)))
    if (!first) continue
    if (realpathSync(join(first, name)).startsWith(keg)) return 'active'
    state = 'shadowed'
  }
  return state
}

export async function scanBrew(): Promise<{ packages: Package[]; records: Map<string, OsvRecord>; notScanned: string[] }> {
  const [vulns, outdated, installed] = await Promise.all([
    brew<Vulns>('vulns', '--json'),
    brew<Outdated>('outdated', '--json=v2'),
    brew<Installed>('info', '--json=v2', '--installed'),
  ])
  const records = await osvRecords([...new Set(vulns.findings.flatMap((f) => f.vulnerabilities.map((v) => v.id)))])

  const prefix = process.env.HOMEBREW_PREFIX ?? (process.arch === 'arm64' ? '/opt/homebrew' : '/usr/local')
  const updates = new Map(outdated.formulae.map((f) => [f.name, f]))
  const requested = installed.formulae.filter((f) => f.installed.some((i) => i.installed_on_request))

  const packages = vulns.findings.map((finding): Package => {
    const { formula: name, version } = finding
    const fullName = installed.formulae.find((f) => f.name === name || f.full_name === name)?.full_name ?? name
    const update = updates.get(fullName) ?? updates.get(name)
    const to = update?.current_version ?? null
    return {
      name,
      from: version,
      to,
      vulns: finding.vulnerabilities.map((v) => ({ ...v, fixed: isFixedBy(finding, to, records.get(v.id)) })),
      command: commandState(name, join(prefix, 'opt', name), process.env.PATH ?? ''),
      requested: requested.some((r) => r.full_name === fullName),
      usedBy: requested
        .filter((r) => r.installed.some((i) => i.runtime_dependencies?.some((d) => d.full_name === fullName)))
        .map((r) => r.name),
      upgrade: `brew upgrade ${name}`,
      notes: update?.pinned ? [`you pinned it; run "brew unpin ${name}" first`] : [],
    }
  })
  return { packages, records, notScanned: [...vulns.skipped_formulae, ...Object.keys(vulns.unscanned_formulae)] }
}
