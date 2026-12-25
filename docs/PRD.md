# fixfirst: product requirements for v0.1

Status: **approved by Rajiv** · 24 December 2026

## In short

fixfirst is a free, open-source command for Mac developers. It checks what's installed on the machine
and in their projects, then shows the few upgrades that fix real vulnerabilities, most urgent first.
It will also check the AI skills their coding agents use, and show which ones need a look.

Scanning packages and projects works today. Skills are new in this version of the PRD. This document covers what's left before other people can use it. One approval
covers everything in [What's left to build](#whats-left-to-build). Publishing needs a second yes.

## The problem

Developers have hundreds of packages from several package managers, and security fixes land every week.
The free scanners list problems but don't say what to do first. On Rajiv's Mac:

- `brew vulns` listed 165 vulnerabilities, 148 of them with no severity rating.
- Three Homebrew packages had upgrades with no confirmed security fix in them.
- One project, `my-app`, had 84 vulnerabilities that apply to a Mac. Two commands clear 83 of them.

AI skills are a newer version of the same problem. A skill is instructions, often with scripts, that an
agent follows with your permissions. Attackers have [published malicious ones](https://xygeni.io/blog/malicious-agent-skills-skills-sh/)
on skills.sh, a public skills directory. On Rajiv's Mac, the shared skills folder's install record lists
43 skills from 13 GitHub repositories:

- 13 have changed at the source since they were installed.
- 1 no longer matches what was installed, and 1 is missing from disk.
- 2 more skills in the folder have no record of where they came from.

## Who it's for

A developer on a Mac who uses Homebrew, Node.js, and npm or pnpm, and looks after their own machine.
Many also use AI coding agents with skills installed.

It isn't for security teams who manage many laptops, or for people who don't use a terminal.

## What makes it different

| Tool | What it does | What fixfirst adds |
|---|---|---|
| `brew vulns` | Lists Homebrew vulnerabilities | Ranking, missing severities, and whether the upgrade helps |
| OSV-Scanner | Scans projects | One view of the machine and its projects |
| Bumblebee | Lists what's installed and matches it to a list you supply | Finds the vulnerabilities and ranks the fixes |
| Snyk Agent Scan, Cisco skill-scanner | Read skills for signs of malicious content | Where each skill came from, and what changed since you installed it |

## Principles

1. **Short.** Five fixes by default, one per upgrade.
2. **Honest.** Never call an upgrade a fix without checking. Always say what wasn't checked.
3. **Read-only.** It never upgrades anything or changes a project. It only writes its own files, in `~/.config/fixfirst`.
4. **Private.** No telemetry. Say exactly what is sent and where.
5. **Safe on untrusted code.** Scanning never runs a project's or a skill's code, and never follows a
   skill's instructions.

## What's built

| Area | What works |
|---|---|
| Homebrew | Finds vulnerabilities, checks each upgrade clears them, shows what depends on the package |
| Node.js | Checks every copy on your PATH, and moves off versions that are out of support |
| Global npm tools | Checks each tool and everything bundled inside it |
| Projects | Checks npm, pnpm, Yarn and Bun lockfiles, and tests the suggested update on a temporary copy |
| Ranking | Known exploited first, then severity, then whether you use it, then how long it's been public |
| Output | Top five, `--all`, `--json`, what changed since the last scan, and an ignore list |

It has 16 passing tests and three local commits. Nothing is published.

## What's left to build

### 1. Works through `npx`

- Compile to JavaScript, because Node won't run TypeScript from an installed package.
- Support Node 22, 24 and 26. People with an outdated Node are the ones who need this tool.
- **Done when:** the packed file, installed in an empty folder, gives the same results as the source.

### 2. Separates development-only problems

- Show when a project's vulnerabilities are only in development tools, and rank those projects lower at
  the same severity.
- **Done when:** tests cover npm and pnpm, and the split for `my-app` matches what npm and pnpm report.

### 3. Checks AI skills

Covers skills in the shared `~/.agents` folder, Claude Code skills and plugins, and Codex skills. A skill
linked into several agents counts once.

| Check | How | What you see |
|---|---|---|
| Blocked by the vendor | Claude Code's own plugin blocklist, already on disk | Listed first, with "remove this" |
| Changed on your Mac | Compare the files with the fingerprint saved at install | "Edited since you installed it" |
| Changed at the source | Compare that fingerprint with GitHub | "Newer version", with a link to the differences |
| Source gone | The repository is deleted or archived | "No longer maintained" |
| Unknown source | No install record | "Can't tell where this came from" |
| Can run code | Look for scripts and hooks in the skill | A label on the results above, not a problem by itself |

- Skills get their own section, "Skills to review". They don't compete with the top five fixes, because
  most have no vulnerability rating.
- A newer version is never called a security fix. A new version can also be the one that was tampered
  with, so the advice is to read the changes before updating.
- Every run says that skill contents weren't checked for malicious instructions, and names tools that try.
- **Done when:** tests cover every row, and the results for Rajiv's Mac match a check by hand.

### 4. Holds up on many projects

- Scan all of `~/projects`, which has 25 npm and pnpm lockfiles, and fix what breaks.
- Show progress while scanning.
- **Done when:** the scan finishes in under 5 minutes, and one broken project doesn't stop the rest.

### 5. A check of the top results

- Check the top 10 results from that scan by hand against the original advisories.
- **Done when:** every one is correct, or the cause is fixed and has a test.

### 6. Ready to publish

- Automated checks on GitHub Actions for each supported Node version, on macOS.
- A README a stranger can follow, with example output, limits and privacy.
- A changelog, and a way to report security problems.
- **Done when:** the release is one command away, and has not been run.

Claude's estimate for all six: about two hours, including slow scans.

## Not in v0.1

- Running upgrades for you
- Judging whether a skill's contents are malicious (see [Why not detect malicious skills?](#why-not-detect-malicious-skills))
- Skills stored inside projects, and skills for agents other than Claude Code and Codex
- MCP servers and editor extensions
- A Mac app, background scans or notifications
- Team features
- Python, Rust or Go projects
- Mac apps, including Homebrew casks
- Node copies that aren't on your PATH
- Suggesting major version upgrades for projects

### Why not detect malicious skills?

- **There's no dependable list to check against.** Packages have OSV.dev. The one open skills feed that
  loaded, ClawSec, held 917 advisories, and none was labelled as a malicious skill.
- **Existing audits miss things and disagree.** Vercel said malicious skills on skills.sh
  [often weren't flagged](https://xygeni.io/blog/malicious-agent-skills-skills-sh/) by its audits. Vercel's
  own `find-skills` is rated safe by one auditor there and critical by another.
- **A wrong "safe" is worse than no answer.** Good detection is a product of its own, and
  [Snyk](https://github.com/snyk/agent-scan) and [Cisco](https://github.com/cisco-ai-defense/skill-scanner)
  already build open-source tools for it.

If a dependable list appears, fixfirst should use it. That's the first thing to revisit for v0.2.

## Privacy and safety requirements

- Package names and versions go to OSV.dev and npm. Project names, paths and code never do.
- For skills, fixfirst asks GitHub about the repositories they came from. Skill names and contents aren't sent.
- Packages in a scope pointed at a private registry are never sent. Projects with a private default
  registry are skipped.
- Private packages on npmjs.com can't be told apart from public ones, so their names are sent. The
  README has to say so.
- Package scripts are always off, and a project's `.npmrc` and `.pnpmfile.cjs` are never used.

## How we'll know it works

- Five developers other than Rajiv try it.
- At least three run it again within two weeks.
- At least three act on something it showed them.

With no telemetry, Rajiv asks them directly. If fewer than three come back, find out why before adding
features.

## Risks

| Risk | What we do about it |
|---|---|
| The list is still too noisy | Development-only split, top five, manual check of the results |
| High severity, but the vulnerable code is never used | Say so in the README. v0.1 can't detect it |
| OSV data is late or wrong | Say what the result is based on. Never print "you're safe" |
| People read "no skill problems" as "my skills are safe" | Every run says contents weren't checked |
| GitHub limits requests from people who aren't signed in | Changes are checked with git, which that limit doesn't apply to. Only the "archived" check uses it, one request per repository; if the limit is hit, the output says so |
| An existing tool adds ranking | Keep v0.1 small, and check rivals again before v0.2 |
| A suggested update breaks a project | Tell people to commit first and run their tests |

## Decisions made for you

Approving the PRD accepts these. Change any of them now.

| Decision | Choice |
|---|---|
| Name | `fixfirst` (free on npm on 24 December 2026) |
| Licence | MIT |
| Home | `github.com/thoughtlessmind/fixfirst` |
| First version | 0.1.0 |
| Dependencies | None at runtime |
| Skills | Show where they came from and what changed. Don't judge their contents |

## What your approval covers

**Claude goes ahead without asking again:**

- Everything in [What's left to build](#whats-left-to-build), with local commits.
- Scanning everything in `~/projects`. This sends those projects' public dependency names to OSV.dev and
  npm, including any projects there that belong to other people. `~/work` and `~/personal` are left alone.
- Reading the skills on this Mac and asking GitHub about their public repositories.

**Claude stops and asks first:**

- Creating the GitHub repository, pushing code, or publishing to npm. Rajiv signs in to npm himself.
- Anything on the "Not in v0.1" list.
- Upgrading, removing or editing anything on the Mac, including skills, or changing any other project.
- A finding that makes the plan above wrong.
