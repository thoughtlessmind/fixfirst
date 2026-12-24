# fixfirst

Shows the few Homebrew upgrades that fix real vulnerabilities on your Mac, most urgent first.

`brew vulns` lists every vulnerability. fixfirst groups them by upgrade, checks that the upgrade
fixes them, and ranks what's left.

```bash
node src/cli.ts          # top 5
node src/cli.ts --all    # every fix
node src/cli.ts --json   # everything, for scripts
```

Needs Homebrew 7 and Node 24. Run `brew update` first to compare against the newest versions.

## How it ranks

1. On [CISA's list](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) of vulnerabilities exploited in the wild
2. Severity, scoring the CVSS v4 ratings that `brew vulns` shows as unknown
3. Whether your shell runs this copy, or something you installed depends on it
4. How long the vulnerability has been public

An upgrade counts as a fix only if OSV.dev knows of a fix and doesn't list the new version as affected.

## Limits

- It never upgrades anything.
- Vulnerabilities titled "... on Windows" are counted but not ranked.
- It doesn't check apps (casks), or packages Homebrew can't match to a source repository.
- "Not affected" is only as good as OSV's data, which can lag behind a new release.

## Privacy

There is no telemetry. `brew vulns` sends your packages' source repositories and versions to OSV.dev,
and fixfirst then asks OSV.dev for the details of each vulnerability it found.
