# fixfirst

Shows the few upgrades that fix real vulnerabilities on your Mac, most urgent first.

```bash
npx fixfirst              # this Mac
npx fixfirst ~/code       # and the npm, pnpm, Yarn and Bun projects in ~/code
```

Part of a real run, with the project renamed:

```text
460 vulnerabilities in 22 places. Checked 1 project. 14 upgrades would help.
Since your last scan (6 days ago): 3 new: ~/code/shop (3); 12 gone: openssl@4 (12).

1. ruby 4.0.7 → 4.0.10_1  [CRITICAL, EXPLOITED]
   Fixes 2 vulnerabilities. Oldest has been public for 72 days
   Worst: Integer Overflow or Wraparound in GitLab [CVE-2026-97229]
   Attackers have used the same flaw against GitLab Community Edition and Enterprise Edition. ruby has it too
   Who runs it: your shell runs a different copy; this one is used by cocoapods
   $ brew upgrade ruby

4. ~/code/shop  [CRITICAL]
   Fixes 83 vulnerabilities; 1 would remain in prismjs 1.27.0. Oldest has been public for 315 days
   Worst: Next.js: Unauthenticated Remote Code Execution in Image Optimization API when SVG files are used (in next 16.1.6)
   23 of these are only in development dependencies
   Before upgrading: commit first, because this updates every dependency within your version ranges
   $ cd ~/code/shop && pnpm update && pnpm update next@16.5.3
   After upgrading: run your tests

Skills and plugins: 67 found. 1 edited or an old copy (research), 31 with a newer version, 4 from an unknown source (--all lists them)
  What the skills say was NOT checked for malicious instructions. Snyk Agent Scan and Cisco skill-scanner try to do that.
```

It never upgrades anything. You choose which commands to run.

Needs macOS and Node 22 or newer. The Homebrew part needs Homebrew 7; run `brew update` first to
compare against the newest versions.

| Option | What it does |
|---|---|
| `--all` | Shows every fix, vulnerability id, skill and warning, not just the top ones |
| `--json` | Prints everything as JSON |
| `--version`, `--help` | Shows the version or the help |

It exits with 1 when part of the scan failed, for example with no internet or a broken lockfile. Finding vulnerabilities
is not a failure, so that alone exits with 0.

### Ignoring a vulnerability

Put its id in `~/.config/fixfirst/ignore`, one per line. The ids are in `[brackets]`, and `--all` shows them all.

```text
CVE-2026-1234                  # everywhere
GHSA-xxxx-xxxx-xxxx in ~/code/shop    # only there
```

They're left out of the results, but still counted at the end, with a reminder if attackers start using
one. Packages listed as malicious can't be ignored. A scanned project can't add to this list.

### What changed since your last scan

Each scan is remembered in `~/.config/fixfirst/last-scan.json`, so the next one can say what's new and what's gone.
"Gone" means it wasn't found this time, which is usually an upgrade, but can also be a deleted project or a
corrected advisory. Parts that didn't finish aren't compared. Delete the file to start again.

## What it checks

- **Homebrew packages**, using `brew vulns`
- **Node.js**: every copy on your PATH
- **Global npm tools**, including the dependencies bundled inside them
- **npm, pnpm, Yarn and Bun projects** in the folders you give it
- **AI skills and plugins** for Claude Code and Codex: which ones changed, and which have no known source

## How it ranks

1. On [CISA's list](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) of vulnerabilities attackers have used
2. Severity, including the CVSS v4 ratings that `brew vulns` shows as unknown. Known malicious npm
   packages count as critical, and are also listed above everything else with how to remove them
3. Whether you use it: your shell runs it, your project ships it, or something you installed needs it
4. How long the vulnerability has been public

An upgrade only counts as a fix if [OSV.dev](https://osv.dev) doesn't list the new version as affected.
For npm tools, it has npm work out what the new version would install. For projects, it runs the
suggested commands on a temporary copy of your `package.json` and lockfile, and counts what's left. If
an upgrade brings in new vulnerabilities, it says so, and it never suggests one that OSV.dev lists as
malicious. For Homebrew packages, it can't see new ones.

## What it can't tell you

- **That you're safe.** It only knows about published vulnerabilities, and that data can be late or wrong.
- **Whether you're really exposed.** A critical bug may be in code you never run, or only matter in a
  setup you don't use. Read the advisory.
- **Whether a skill is malicious.** It shows where skills came from and what changed, not whether their
  instructions are safe. [Snyk Agent Scan](https://github.com/snyk/agent-scan) and
  [Cisco skill-scanner](https://github.com/cisco-ai-defense/skill-scanner) try to check that.
- **Anything about** Mac apps, other languages, or Node copies that aren't on your PATH.

It also has these limits:

- Project updates stay within a major version. In npm workspaces, it can't move a version pinned in a
  member package.
- It won't try updates for projects with dependencies from git, web addresses or a private registry. It
  still lists their vulnerabilities.
- If a `pnpm-workspace.yaml` uses YAML features such as anchors or escapes, no update is tried, and the
  project may not be checked at all.
- If a pnpm project sets its Node version with `devEngines.runtime`, no update is tried.
- Projects need a lockfile: `package-lock.json`, `pnpm-lock.yaml` from pnpm 9 or newer, `yarn.lock` or `bun.lock`.
  It can't read Bun's older `bun.lockb`.
- Yarn and Bun updates are only tried with a copy that's already on your Mac. Projects on Yarn 2 or newer that
  keep Yarn in the project itself need it set up with Corepack too.
- Classic Yarn can't update just its lockfile, so trying an update downloads the packages. A big project can take a
  minute and some disk space, which is mostly Yarn's own cache.
- If a `bunfig.toml` sets a registry other than npm's, or any scopes, Bun projects under it aren't checked.
- Local edits are spotted in skills, but not in Claude Code plugins, which don't record a fingerprint.
- Vulnerabilities whose title says "on Windows" and no other system are counted but not ranked.

## Privacy

There's no telemetry. These services see something about what you have installed:

| Service | What it sees |
|---|---|
| OSV.dev | Package names and versions, and the source repositories of Homebrew packages |
| npm | Names of global tools that have a vulnerability, and the dependencies of projects that do |
| GitHub | Which public repositories your skills and plugins came from |

Project names, paths, code and skill contents are never sent. The list of your last scan stays on your Mac. Neither are packages in a scope you've
pointed at a private registry. If your default registry is private, npm packages and projects aren't
checked at all, because their names can't be told apart. The same goes for one project's own settings.
**Private packages on npmjs.com can't be told apart from public ones, so their names are sent.**

If `GITHUB_TOKEN` or `GH_TOKEN` is set, it's used to ask GitHub whether repositories are archived. It
goes only to GitHub.

fixfirst also downloads public lists from CISA, nodejs.org and GitHub.

## Safety

Scanning doesn't run code from your projects, packages or skills. Package scripts and git dependencies
are off, and a project's `.npmrc`, `.pnpmfile.cjs`, own copies of `npm`, `yarn` or `brew` are ignored.
If it names an official Yarn version you already have, that one is used. Yarn and Bun run in a macOS sandbox that
stops them from starting other programs.

It changes nothing on your Mac except its own files in `~/.config/fixfirst` and your package managers' caches.

Start it from your home folder, not from inside a project you don't trust. `npx` itself reads the
project it's started in, before fixfirst gets a say.

## Contributing

```bash
npm ci
npm start -- ~/code
npm test && npm run typecheck
```

[MIT licence](LICENSE). CVSS v4 scoring is from [FIRST](https://github.com/FIRSTdotorg/cvss-v4-calculator)
(BSD-2-Clause, in `vendor/`).
