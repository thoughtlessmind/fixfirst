# fixfirst

Shows the few upgrades that fix real vulnerabilities on your Mac, most urgent first.

It checks Homebrew packages, every Node.js on your PATH, and global npm packages including the
dependencies bundled inside them. Give it a folder and it checks the npm and pnpm projects in it too.
It groups vulnerabilities by upgrade, checks that the upgrade
fixes them, and ranks what's left.

```bash
node src/cli.ts          # top 5
node src/cli.ts --all    # every fix
node src/cli.ts ~/code   # also the npm and pnpm projects in ~/code
node src/cli.ts --json   # everything, for scripts
```

Needs Node 24, and Homebrew 7 for the Homebrew part. Run `brew update` first to compare against the newest versions.

## How it ranks

1. On [CISA's list](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) of vulnerabilities exploited in the wild
2. Severity, scoring the CVSS v4 ratings that `brew vulns` shows as unknown. Known malicious npm packages count as critical
3. Whether your shell runs this copy, or something you installed depends on it
4. How long the vulnerability has been public

An upgrade counts as a fix only if OSV.dev doesn't list the new version as affected. For Homebrew, OSV
must also know of a fix. For npm, fixfirst has npm work out what the newest version would install, in a
temporary folder and without running any package code.

For a project, it runs the update commands it suggests on a temporary copy of your `package.json` and
lockfile, and reports what they clear. Your project isn't touched.

## Limits

- It never upgrades anything.
- Vulnerabilities whose title says "on Windows" and no other system are counted but not ranked.
- A vulnerability in a bundled dependency may not be reachable from the tool that bundles it.
- It checks global packages only for the npm your shell runs.
- Projects: no Yarn or Bun, and no split between development and production dependencies. It suggests
  only updates within a major version. In npm workspaces it can't bump versions pinned in a member package.
- It doesn't check apps (casks), or packages Homebrew can't match to a source repository.
- "Not affected" is only as good as OSV's data, which can lag behind a new release.

## Privacy

There is no telemetry. These services see what you have installed:

- **OSV.dev:** package names and versions, and the source repositories of Homebrew packages
- **npm:** the names of global packages that have a vulnerability, and the dependencies of projects that do

Project names and code are never sent, nor are packages in a scope you've pointed at a private registry.
Projects whose `.npmrc` sets a private default registry are skipped.
Private packages on npmjs.com, or behind a private default registry, can't be told apart and are sent.
fixfirst also downloads public lists from CISA, nodejs.org and GitHub.
