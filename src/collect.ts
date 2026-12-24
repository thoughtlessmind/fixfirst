import { execFile } from 'node:child_process'
import { existsSync, readdirSync, realpathSync } from 'node:fs'
import { delimiter, join, sep } from 'node:path'
import type { Command, Finding, Formula, Input, OsvRecord } from './rank.ts'

const KEV = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'

type Vulns = { findings: Finding[]; checked: number; skipped_formulae: string[]; unscanned_formulae: Record<string, unknown> }
type Outdated = { formulae: { name: string; current_version: string; pinned: boolean }[] }
type Installed = {
  formulae: {
    name: string
    full_name: string
    installed: { installed_on_request: boolean; runtime_dependencies: { full_name: string }[] | null }[]
  }[]
}
export type Scan = Input & { checked: number; notScanned: string[]; warnings: string[] }

function brew<T>(...args: string[]): Promise<T> {
  return new Promise((resolve, reject) => {
    // No auto-update: a scan must not change anything on the machine.
    const env = { ...process.env, HOMEBREW_NO_AUTO_UPDATE: '1' }
    execFile('brew', args, { env, maxBuffer: 256 * 1024 * 1024 }, (error, stdout, stderr) => {
      try {
        // `brew vulns` exits 1 when it finds something, so judge by the output instead.
        resolve(JSON.parse(stdout) as T)
      } catch {
        reject(new Error(`brew ${args.join(' ')} failed: ${stderr.trim() || error?.message || 'no JSON output'}`))
      }
    })
  })
}

async function getJson<T>(url: string): Promise<T> {
  for (let attempt = 1; ; attempt++) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(15_000) })
      if (!res.ok) throw new Error(`${url} returned ${res.status}`)
      return (await res.json()) as T
    } catch (error) {
      if (attempt === 2) throw error
    }
  }
}

async function osvRecords(ids: string[]): Promise<Map<string, OsvRecord>> {
  const records = new Map<string, OsvRecord>()
  const queue = [...ids]
  const worker = async () => {
    for (let id = queue.pop(); id; id = queue.pop()) {
      const record = await getJson<OsvRecord>(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`).catch(() => null)
      if (record) records.set(id, record)
    }
  }
  await Promise.all(Array.from({ length: 20 }, worker))
  return records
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

export async function collect(): Promise<Scan> {
  const warnings: string[] = []
  const [vulns, outdated, installed, exploited] = await Promise.all([
    brew<Vulns>('vulns', '--json'),
    brew<Outdated>('outdated', '--json=v2'),
    brew<Installed>('info', '--json=v2', '--installed'),
    getJson<{ vulnerabilities: { cveID: string; vendorProject: string; product: string }[] }>(KEV)
      .then((kev) => new Map(kev.vulnerabilities.map((v) => [v.cveID, `${v.vendorProject} ${v.product}`])))
      .catch(() => {
        warnings.push("Couldn't load CISA's known-exploited list, so nothing is marked as exploited.")
        return new Map<string, string>()
      }),
  ])

  const ids = [...new Set(vulns.findings.flatMap((f) => f.vulnerabilities.map((v) => v.id)))]
  const records = await osvRecords(ids)
  if (records.size < ids.length) {
    warnings.push(`Couldn't load ${ids.length - records.size} of ${ids.length} OSV records; those are listed as not fixed.`)
  }

  const prefix = process.env.HOMEBREW_PREFIX ?? (process.arch === 'arm64' ? '/opt/homebrew' : '/usr/local')
  const updates = new Map(outdated.formulae.map((f) => [f.name, f]))
  const requested = installed.formulae.filter((f) => f.installed.some((i) => i.installed_on_request))
  const formulae = new Map<string, Formula>()
  for (const { name, full_name } of installed.formulae) {
    formulae.set(name, {
      latest: updates.get(full_name)?.current_version ?? updates.get(name)?.current_version,
      pinned: (updates.get(full_name) ?? updates.get(name))?.pinned ?? false,
      requested: requested.some((r) => r.name === name),
      usedBy: requested
        .filter((r) => r.installed.some((i) => i.runtime_dependencies?.some((d) => d.full_name === full_name)))
        .map((r) => r.name),
      command: commandState(name, join(prefix, 'opt', name), process.env.PATH ?? ''),
    })
  }

  return {
    findings: vulns.findings,
    formulae,
    records,
    exploited,
    now: new Date(),
    checked: vulns.checked,
    notScanned: [...vulns.skipped_formulae, ...Object.keys(vulns.unscanned_formulae)],
    warnings,
  }
}
