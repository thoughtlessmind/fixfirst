#!/usr/bin/env node
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { scanBrew } from './brew.ts'
import { applyIgnores, compare, readHistory, readIgnores, saveHistory, type Changes, type History } from './history.ts'
import { scanNode, scanNpm } from './node.ts'
import { getJson, osvRecords } from './osv.ts'
import { scanProjects } from './projects.ts'
import { scanSkills, type Review } from './skills.ts'
import { isMalware, rank, type Fix, type Malware, type OsvRecord, type Package } from './rank.ts'
import { clean, safeEnv, type Warning } from './run.ts'

const HELP = `fixfirst: the upgrades that fix real vulnerabilities on your Mac, most urgent first

  fixfirst [folder...]

Checks Homebrew packages, the Node.js copies on your PATH, and global npm packages.
Also lists the AI skills and Claude Code plugins worth a look.
Give it folders to check the npm, pnpm, Yarn and Bun projects in them too.

  --all          show every fix, id, skill and warning, not just the top ones
  --json         print everything as JSON
  -v, --version  show the version
  -h, --help     show this message

Exits with 1 when part of the scan failed, so the results are incomplete.

To ignore a vulnerability, put its id on a line in ~/.config/fixfirst/ignore,
or "CVE-2026-1234 in ~/code/shop" to ignore it in one place only.

It never upgrades anything. Package names and versions go to OSV.dev and npm,
and GitHub is asked about the repositories your skills came from.
Run "brew update" first for the newest Homebrew versions.`

const KEV = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`
/** Everything printed as text goes through here, so no source can be forgotten. */
function cleanAll<T>(value: T): T {
  if (typeof value === 'string') return clean(value) as T
  if (Array.isArray(value)) return value.map(cleanAll) as T
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, cleanAll(v)])) as T
  return value
}

type Source = { projects?: number; packages: Package[]; records?: Map<string, OsvRecord>; notScanned?: string[]; warnings?: Warning[]; failed?: boolean; /** there's nothing to scan, such as no Homebrew */ isMissing?: boolean }

async function scan(folders: string[], now: Date) {
  const progress = (text: string) => process.stderr.isTTY && console.error(text)
  const warnings: Warning[] = []
  let incomplete = false
  const source = (name: string, work: Promise<Source>) =>
    work
      .catch((error: Error & { code?: string; syscall?: string; path?: string }): Source => {
        // Not having Homebrew is fine. Not being able to run it isn't.
        const isMissing = error.code === 'ENOENT' && error.syscall?.startsWith('spawn')
        warnings.push(`${name} NOT checked: ${isMissing ? `${error.path} isn't installed` : error.message}`)
        return { packages: [], failed: !isMissing, isMissing }
      })
      .finally(() => progress(`Finished: ${name}`))
  const [brew, node, npm, projects, skills, exploited] = await Promise.all([
    source('Homebrew', scanBrew()),
    source('Node.js', scanNode(now)),
    source('Global npm packages', scanNpm()),
    source('Your projects', scanProjects(folders, folders.length ? progress : undefined)),
    scanSkills().catch((error: Error) => {
      incomplete = true
      warnings.push(`AI skills NOT checked: ${error.message}`)
      return null
    }),
    getJson<{ vulnerabilities: { cveID: string; vendorProject: string; product: string }[] }>(KEV)
      .then((kev) => new Map(kev.vulnerabilities.map((v) => [v.cveID, v.vendorProject === v.product ? v.product : `${v.vendorProject} ${v.product}`])))
      .catch(() => {
        incomplete = true
        warnings.push("Couldn't load CISA's known-exploited list, so nothing is marked as exploited.")
        return new Map<string, string>()
      }),
  ])
  const sources = [brew, node, npm, projects]
  const all = sources.flatMap((s) => s.packages)
  const ids = new Set(all.flatMap((p) => [...p.vulns, ...(p.adds ?? [])].map((v) => v.id)))
  const records = new Map([...(brew.records ?? []), ...(await osvRecords([...ids].filter((id) => !brew.records?.has(id))))])
  const missing = [...ids].filter((id) => !records.has(id)).length
  if (missing) warnings.push(`Couldn't load details for ${missing} of ${ids.size} vulnerabilities, so their ratings may be missing.`)

  const { ignores, bad } = readIgnores()
  if (bad.length) warnings.push(`Lines in ~/.config/fixfirst/ignore that aren't "ID" or "ID in place", or that would hide malware: ${bad.join(', ')}`)
  const { packages, ignored } = applyIgnores(all, ignores, records, exploited)
  const ranked = rank(packages, { records, exploited, now })

  const parts: [string, Source][] = [['Homebrew', brew], ['Node.js', node], ['Global npm packages', npm]]
  if (folders.length) parts.push([`Projects in ${folders.map((f) => resolve(f)).toSorted().join(', ')}`, projects])
  const history: History = Object.fromEntries(
    parts.filter(([, s]) => !s.failed && !s.isMissing).map(([name, s]) => [name, { at: now.toISOString(), found: s.packages.flatMap((p) => p.vulns.map((v): [string, string] => [p.name, v.id])) }]),
  )
  const before = readHistory()
  const changes = compare(before, history)
  if (changes) {
    const isHidden = (f: { id: string; name: string }) => ranked.windowsOnly.includes(f.id) || ignored.some((i) => i.id === f.id && i.name === f.name)
    changes.appeared = changes.appeared.filter((f) => !isHidden(f))
  }
  try {
    saveHistory({ ...before, ...history })
  } catch (error) {
    warnings.push(`Couldn't save this scan, so the next one can't show what changed: ${(error as Error).message}`)
  }

  return {
    ...ranked,
    ignored,
    changes,
    packages: packages.filter((p) => p.vulns.length > 0).length,
    vulnerabilities: packages.reduce((n, p) => n + p.vulns.length, 0),
    incomplete: incomplete || missing > 0 || sources.some((s) => s.failed),
    projects: projects.projects ?? 0,
    skills,
    notScanned: sources.flatMap((s) => s.notScanned ?? []),
    warnings: [...warnings, ...sources.flatMap((s) => s.warnings ?? [])],
  }
}

const inSome = (names: string[]) => (names.length ? ` in ${names.slice(0, 3).join(', ')}${names.length > 3 ? ` and ${names.length - 3} more` : ''}` : '')

/** "ruby (2), ~/code/shop (1) and 3 more" */
function countByName(found: { name: string }[], all?: boolean): string {
  const counts = [...Map.groupBy(found, (f) => f.name)].map(([name, group]) => `${name} (${group.length})`)
  const shown = all ? counts : counts.slice(0, 3)
  return `${shown.join(', ')}${counts.length > shown.length ? ` and ${counts.length - shown.length} more` : ''}`
}

function showChanges({ since, appeared, gone }: Changes, now: Date, all?: boolean): string {
  const days = Math.floor((now.getTime() - Date.parse(since)) / 86_400_000)
  const list = (found: { name: string }[], what: string) => `${found.length} ${what}${found.length ? `: ${countByName(found, all)}` : ''}`
  return `Since your last scan (${days < 1 ? 'less than a day ago' : `${plural(days, 'day')} ago`}): ${appeared.length + gone.length === 0 ? 'nothing changed' : `${list(appeared, 'new')}; ${list(gone, 'gone')}`}.`
}

/** One line for each reason, however many things it's true of. */
function groupWarnings(warnings: Warning[], all?: boolean): string[] {
  const reason = (w: Warning) => (typeof w === 'string' ? w : w.text.replace(/^ was /, ' were '))
  return [...Map.groupBy(warnings, reason)].map(([text, group]) => {
    const names = [...new Set(group.flatMap((w) => (typeof w === 'string' ? [] : [w.name])))]
    if (names.length < 2) return typeof group[0] === 'string' ? text : group[0].name + group[0].text
    const shown = all ? names : names.slice(0, 3)
    return `${shown.join(', ')}${names.length > shown.length ? ` and ${names.length - shown.length} more (--all lists them)` : ''}${text}`
  })
}

/** The flaw may be shared code, so the product attackers went for is often another one. */
function whoWasAttacked(f: Fix): string {
  const isSame = !f.project && f.exploitedIn!.toLowerCase().includes(f.name.toLowerCase())
  return `Attackers have used ${isSame ? 'this' : 'the same flaw'} against ${f.exploitedIn}${isSame ? '' : `. ${f.project ? 'This project' : f.name} has it too`}`
}

function whoRunsIt(f: Fix): string {
  const by = f.usedBy.length ? `used by ${f.usedBy.slice(0, 3).join(', ')}${f.usedBy.length > 3 ? ` and ${f.usedBy.length - 3} more` : ''}` : ''
  if (f.command === 'active') return ['your shell runs this copy', by].filter(Boolean).join('; ')
  if (f.command === 'shadowed') return `your shell runs a different copy${by ? `; this one is ${by}` : ''}`
  return by || (f.requested ? 'you installed it; not on your PATH' : 'nothing you installed uses it')
}

function show(f: Fix, i: number, all?: boolean): string {
  return [
    `${i + 1}. ${f.name}${f.project ? '' : ` ${f.from} → ${f.to}`}  [${f.severity}${f.exploitedIn ? ', EXPLOITED' : ''}]`,
    `   Fixes ${plural(f.fixes.length, 'vulnerability', 'vulnerabilities')}${f.remaining.length ? `; ${f.remaining.length} would remain${inSome(f.remainingIn)}` : ''}` +
      (f.daysKnown === null ? '' : `. Oldest has been public for ${plural(f.daysKnown, 'day')}`),
    `   Worst: ${f.worst ? `${f.worst} [${f.worstId}]` : f.worstId}`,
    all && f.fixes.length > 1 && `   All of them: ${f.fixes.join(', ')}`,
    f.devFixes > 0 && `   ${f.devFixes === f.fixes.length ? 'All' : f.devFixes} of these ${f.devFixes === 1 && f.fixes.length > 1 ? 'is' : 'are'} only in development dependencies`,
    f.adds.length > 0 && `   Brings in ${plural(f.adds.length, 'vulnerability', 'vulnerabilities')} you don't have now, the worst rated ${f.adds[0].severity.toLowerCase()}: ${f.adds.slice(0, 3).map((v) => v.id).join(', ')}`,
    f.exploitedIn && `   ${whoWasAttacked(f)}`,
    !f.project && `   Who runs it: ${whoRunsIt(f)}`,
    f.notes.length > 0 && `   Before upgrading: ${f.notes.join('; ')}`,
    f.upgrade && `   $ ${f.upgrade}`,
    f.howTo && `   To upgrade: ${f.howTo}`,
    !!f.after?.length && `   After upgrading: ${f.after.join('; ')}`,
  ]
    .filter(Boolean)
    .join('\n')
}

function showMalware(m: Malware): string {
  const where = m.packages.some((p) => p.startsWith(`${m.name} `)) ? '' : ` in ${[m.name, ...m.copies].join(', ')}`
  return [
    `REMOVE THIS: ${m.packages.join(', ')}${where} ${m.packages.length === 1 ? 'is' : 'are'} listed as malicious (${m.ids.join(', ')})`,
    '   If it was ever installed, its code may have run. Change any passwords, tokens and keys this Mac could reach',
    m.cleared ? '   An upgrade clears it' : '   No confirmed clean version, so remove it, or whatever brings it in',
    m.command && `   $ ${m.command}`,
  ]
    .filter(Boolean)
    .join('\n')
}

const NOT_JUDGED = '  What the skills say was NOT checked for malicious instructions. Snyk Agent Scan and Cisco skill-scanner try to do that.'

function showSkillsBriefly(r: Review): string {
  const count = (groups: { names: string[] }[]) => groups.reduce((n, g) => n + g.names.length, 0)
  const counts = [
    r.edited.length > 0 && `${r.edited.length} edited or an old copy (${r.edited.slice(0, 3).join(', ')}${r.edited.length > 3 ? ', …' : ''})`,
    r.newer.length > 0 && `${count(r.newer)} with a newer version`,
    r.gone.length > 0 && `${count(r.gone)} whose source is gone or archived`,
    r.unknown.length > 0 && `${r.unknown.length} from an unknown source`,
    r.unchecked.length > 0 && `${r.unchecked.length} that couldn't be checked for changes`,
  ].filter(Boolean)
  return [
    `Skills and plugins: ${r.total} found. ${counts.length ? `${counts.join(', ')} (--all lists them)` : 'Nothing has changed since you installed them'}`,
    ...r.blocked.map((b) => `  REMOVE THIS: ${b.name}. Claude Code blocks it: ${b.reason}`),
    NOT_JUDGED,
  ].join('\n')
}

function showSkills(r: Review): string {
  const names = (list: string[]) => list.map((n) => n + (r.runsCode.includes(n) ? '*' : '')).join(', ')
  const lines = [
    ...r.blocked.map((b) => `  REMOVE THIS: ${names([b.name])}. Claude Code blocks it: ${b.reason}`),
    r.edited.length > 0 && `  Doesn't match what was installed (edited, or an old copy): ${names(r.edited)}`,
    ...r.gone.map((g) => `  ${g.why}: ${names(g.names)}, from ${g.link}`),
    ...r.newer.map((g) => `  Newer version: ${names(g.names)}\n    Read the changes before you update: ${g.link}`),
    r.unknown.length > 0 && `  Nothing records where these came from, so they can't be checked (fine if you wrote them): ${names(r.unknown)}`,
    r.archivedUnknown > 0 && `  Couldn't ask GitHub whether ${plural(r.archivedUnknown, 'repository is', 'repositories are')} still maintained. Try again in an hour, or set GITHUB_TOKEN`,
    r.unchecked.length > 0 && `  Couldn't check for changes: ${names(r.unchecked)}`,
  ].filter(Boolean)
  return [
    `Skills to review (${plural(r.total, 'skill or plugin', 'skills and plugins')} found)`,
    ...(lines.length ? lines : ['  Nothing has changed since you installed them']),
    r.runsCode.length > 0 && '  * includes scripts or hooks that can run on this Mac',
    NOT_JUDGED,
  ].filter(Boolean).join('\n')
}

async function main() {
  const { values, positionals } = parseArgs({ allowPositionals: true, options: { all: { type: 'boolean' }, json: { type: 'boolean' }, help: { type: 'boolean', short: 'h' }, version: { type: 'boolean', short: 'v' } } })
  if (values.help) return console.log(HELP)
  if (values.version) return console.log((JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string }).version)
  // npx only warns about this, and carries on.
  if (Number(process.versions.node.split('.')[0]) < 22) {
    throw new Error(`needs Node 22 or newer, and this is Node ${process.versions.node}. Get a newer one from https://nodejs.org or your version manager, then try again`)
  }
  process.env = safeEnv(process.env)

  if (process.stderr.isTTY) console.error('Scanning. This takes about a minute, or longer with many projects.')
  const now = new Date()
  const result = await scan(positionals, now)
  if (result.incomplete) process.exitCode = 1
  // JSON escapes most control characters itself, but not these.
  if (values.json) return console.log(JSON.stringify({ ...result, warnings: result.warnings.map((w) => (typeof w === 'string' ? w : w.name + w.text)) }, null, 2).replace(/[\x7f-\x9f\u200e\u200f\u2028-\u202e\u2066-\u2069]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`))

  const { fixes, unfixed, windowsOnly, malware, notScanned, warnings, skills, ignored, changes } = cleanAll(result)
  const shown = values.all ? fixes : fixes.slice(0, 5)
  for (const m of malware) console.log(`${showMalware(m)}\n`)
  for (const w of groupWarnings(warnings, values.all)) console.log(`Warning: ${w}`)
  if (warnings.length) console.log()
  if (result.incomplete) console.log('Part of the scan failed (see the warnings above), so this is NOT an all-clear.\n')
  console.log(`${result.incomplete ? 'Found so far: ' : ''}${plural(result.vulnerabilities, 'vulnerability', 'vulnerabilities')} in ${plural(result.packages, 'place')}.${positionals.length ? ` Checked ${plural(result.projects, 'project')}.` : ''} ${plural(fixes.length, 'upgrade')} would help.`)
  if (changes) console.log(showChanges(changes, now, values.all))
  console.log()
  for (const [i, f] of shown.entries()) console.log(`${show(f, i, values.all)}\n`)
  if (fixes.length > shown.length) console.log(`${fixes.length - shown.length} more: ${fixes.slice(shown.length).map((f) => f.name).join(', ')} (--all shows them)\n`)

  if (skills?.total) console.log(`${values.all ? showSkills(skills) : showSkillsBriefly(skills)}\n`)

  const useless = unfixed.filter((u) => u.upgradeWontHelp)
  const rest = unfixed.filter((u) => !u.upgradeWontHelp && !fixes.some((f) => f.name === u.name) && !u.ids.every(isMalware))
  const untested = rest.filter((u) => u.untested)
  const waiting = rest.filter((u) => !u.untested)
  const list = (us: typeof unfixed) => us.map((u) => `${u.name} (${u.exploitedIn ? 'EXPLOITED, ' : ''}${u.severity.toLowerCase()}${inSome(u.in)}${values.all ? `: ${u.ids.join(' ')}` : ''})`).join(', ')
  if (useless.length) console.log(`Upgrade exists, but no confirmed security fix in it: ${list(useless)}`)
  if (untested.length) console.log(`Couldn't test an update, so there may be a fix (see the warnings above): ${list(untested)}`)
  if (waiting.length) console.log(`No fix found, or only in a major upgrade: ${list(waiting)}`)
  if (ignored.length) {
    const exploited = ignored.filter((i) => i.exploited)
    console.log(`Ignored by you: ${countByName(ignored, values.all)}${exploited.length ? `. Attackers have used ${exploited.length} of these, so look again: ${[...new Set(exploited.map((i) => i.id))].join(', ')}` : ''}`)
  }
  if (windowsOnly.length) console.log(`Ignored: ${plural(windowsOnly.length, 'Windows-only vulnerability', 'Windows-only vulnerabilities')}`)
  console.log(`Not checked: ${notScanned.length ? `${plural(notScanned.length, 'package')} with no public source to match, ` : ''}apps, ${positionals.length ? '' : 'your projects (give it a folder), '}and Node copies that aren't on your PATH`)
}

main().catch((error: Error) => {
  console.error(`fixfirst: ${clean(error.message)}`)
  process.exitCode = 1
})
