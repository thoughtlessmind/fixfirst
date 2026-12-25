# fixfirst

Shows the few upgrades that fix real vulnerabilities on your Mac, most urgent first.

```bash
npx fixfirst              # this Mac
npx fixfirst ~/code       # and the npm and pnpm projects in ~/code
```

Part of a real run, with the project renamed:

```text
460 vulnerabilities in 22 places. Checked 1 project. 14 upgrades would help.

1. ruby 4.0.7 → 4.0.10_1  [CRITICAL, EXPLOITED]
   Fixes 2 vulnerabilities. Oldest has been public for 72 days
   Worst: Integer Overflow or Wraparound in GitLab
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

Skills to review (67 skills and plugins found)
  Doesn't match what was installed (edited, or an old copy): research
  Newer version: stripe-best-practices
    Read the changes before you update: https://github.com/stripe/ai/compare/ddbb32594e7e...HEAD
  What the skills say was NOT checked for malicious instructions. Snyk Agent Scan and Cisco skill-scanner try to do that.
```

It never upgrades anything. You choose which commands to run.

Needs macOS and Node 22 or newer. The Homebrew part needs Homebrew 7; run `brew update` first to
compare against the newest versions.

| Option | What it does |
|---|---|
| `--all` | Shows every fix, not just the top five, and every name in the warnings |
| `--json` | Prints everything as JSON |
| `--version`, `--help` | Shows the version or the help |

It exits with 1 when part of the scan failed, for example with no internet or a broken lockfile. Finding vulnerabilities
is not a failure, so that alone exits with 0.

## What it checks

- **Homebrew packages**, using `brew vulns`
- **Node.js**: every copy on your PATH
- **Global npm tools**, including the dependencies bundled inside them
- **npm and pnpm projects** in the folders you give it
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
- **Anything about** Mac apps, Yarn or Bun projects, other languages, or Node copies that aren't on your PATH.

It also has these limits:

- Project updates stay within a major version. In npm workspaces, it can't move a version pinned in a
  member package.
- It won't try updates for projects with dependencies from git, web addresses or a private registry. It
  still lists their vulnerabilities.
- If a `pnpm-workspace.yaml` uses YAML features such as anchors or escapes, no update is tried, and the
  project may not be checked at all.
- If a pnpm project sets its Node version with `devEngines.runtime`, no update is tried.
- Projects need a lockfile: `package-lock.json`, or `pnpm-lock.yaml` from pnpm 9 or newer.
- Local edits are spotted in skills, but not in Claude Code plugins, which don't record a fingerprint.
- Vulnerabilities whose title says "on Windows" and no other system are counted but not ranked.

## Privacy

There's no telemetry. These services see something about what you have installed:

| Service | What it sees |
|---|---|
| OSV.dev | Package names and versions, and the source repositories of Homebrew packages |
| npm | Names of global tools that have a vulnerability, and the dependencies of projects that do |
| GitHub | Which public repositories your skills and plugins came from |

Project names, paths, code and skill contents are never sent. Neither are packages in a scope you've
pointed at a private registry. If your default registry is private, npm packages and projects aren't
checked at all, because their names can't be told apart. The same goes for one project's own settings.
**Private packages on npmjs.com can't be told apart from public ones, so their names are sent.**

If `GITHUB_TOKEN` or `GH_TOKEN` is set, it's used to ask GitHub whether repositories are archived. It
goes only to GitHub.

fixfirst also downloads public lists from CISA, nodejs.org and GitHub.

## Safety

Scanning doesn't run code from your projects, packages or skills. Package scripts and git dependencies
are off, and a project's `.npmrc`, `.pnpmfile.cjs`, chosen package manager version and own copies of
`npm` or `brew` are ignored.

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
