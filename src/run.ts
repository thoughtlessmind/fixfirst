import { execFile } from 'node:child_process'
import { homedir } from 'node:os'
import { delimiter, isAbsolute } from 'node:path'
import { promisify, stripVTControlCharacters } from 'node:util'

const execute = promisify(execFile)

/**
 * npx puts the current project's own commands first on PATH, so a project could supply its own "npm" or "brew".
 * Git hooks set GIT_DIR, which would point our git commands at the user's repository.
 */
export function safeEnv(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const path = (env.PATH ?? '').split(delimiter).filter((dir) => isAbsolute(dir) && !/\/node_modules\/\.bin\/*$/.test(dir))
  return { ...Object.fromEntries(Object.entries(env).filter(([key]) => !key.startsWith('GIT_'))), PATH: path.join(delimiter) }
}

/** Runs a command. npm and pnpm get no git: a git dependency can bring settings that run its own code. */
export async function run(command: string, args: string[], options: { cwd?: string; timeout?: number; env?: NodeJS.ProcessEnv } = {}): Promise<string> {
  const noGit = { npm_config_git: '/usr/bin/false', npm_config_ignore_scripts: 'true', GIT_ALLOW_PROTOCOL: 'none', COREPACK_ENABLE_NETWORK: '0' }
  const env = { ...safeEnv(process.env), ...(command === 'npm' || command === 'pnpm' ? noGit : {}), ...options.env }
  const { stdout } = await execute(command, args, { cwd: homedir(), timeout: 60_000, maxBuffer: 256 * 1024 * 1024, ...options, env })
  return stdout
}

/** Names and advisories come from strangers: keep them from driving the terminal or faking lines of output. */
export const clean = (s: string) => stripVTControlCharacters(s).replace(/[\x00-\x1f\x7f-\x9f\u200e\u200f\u2028-\u202e\u2066-\u2069]/g, ' ')

/** Node ships a stand-in for pnpm that downloads the real one on first use. We don't let it. */
export const isPnpmMissing = (error: Error & { code?: string; stderr?: string }) =>
  error.code === 'ENOENT' || /corepack|Network access disabled by the environment/i.test(`${error.stderr}${error.message}`)

/** Text on its own, or what's true of one named thing (" was NOT checked: ..."), so that many alike can be shown as one. */
export type Warning = string | { name: string; text: string }

/** Why an update couldn't be tested, in words. */
export function whyNot(error: Error & { stderr?: string }, manager: 'npm' | 'pnpm'): string {
  if (/ERESOLVE/.test(error.stderr ?? '')) return 'npm says its dependencies conflict with each other'
  if (manager === 'pnpm' && isPnpmMissing(error)) return "pnpm isn't set up on this Mac"
  return (error.stderr?.trim() || error.message).split('\n')[0]
}

/** A command or online service failed us, unlike a conflict or a package that isn't there, which trying again won't change. */
export const isLookupFailure = (error: Error & { stderr?: string }) =>
  ('cmd' in error || 'url' in error) && !isPnpmMissing(error) && !/ERESOLVE|ETARGET|E404|NO_MATCHING_VERSION|FETCH_404/.test(`${error.stderr}${error.message}`)

export const tilde = (path: string) => (path === homedir() || path.startsWith(`${homedir()}/`) ? `~${path.slice(homedir().length)}` : path)

export const isPublicRegistry = (url: unknown) => /^https?:\/\/registry\.(npmjs\.org|yarnpkg\.com)(\/|$)/.test(String(url))
