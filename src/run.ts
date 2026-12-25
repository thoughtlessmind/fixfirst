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

/**
 * Yarn can run code from a dependency just to work out versions. Without new processes, it can't.
 * That includes git, and it costs nothing here, because none of our commands need one.
 */
const NO_NEW_PROCESSES = ['-p', '(version 1)(allow default)(deny process-fork)']

/** Runs a command. Package managers get no git: a git dependency can bring settings that run its own code. */
export async function run(command: string, args: string[], options: { cwd?: string; timeout?: number; env?: NodeJS.ProcessEnv } = {}): Promise<string> {
  const noGit = { npm_config_git: '/usr/bin/false', npm_config_ignore_scripts: 'true', GIT_ALLOW_PROTOCOL: 'none', COREPACK_ENABLE_NETWORK: '0', YARN_ENABLE_SCRIPTS: 'false', YARN_ENABLE_TELEMETRY: 'false', YARN_ENABLE_IMMUTABLE_INSTALLS: 'false', DO_NOT_TRACK: '1' }
  const env = { ...safeEnv(process.env), ...(/^(npm|pnpm|yarn|bun)$/.test(command) ? noGit : {}), ...options.env }
  const isBoxed = command === 'yarn' || command === 'bun'
  const { stdout } = await execute(isBoxed ? '/usr/bin/sandbox-exec' : command, isBoxed ? [...NO_NEW_PROCESSES, command, ...args] : args, { cwd: homedir(), timeout: 60_000, maxBuffer: 256 * 1024 * 1024, ...options, env })
  return stdout
}

/** Names and advisories come from strangers: keep them from driving the terminal or faking lines of output. */
export const clean = (s: string) => stripVTControlCharacters(s).replace(/[\x00-\x1f\x7f-\x9f\u200e\u200f\u2028-\u202e\u2066-\u2069]/g, ' ')

/** Node ships stand-ins for pnpm and Yarn that download the real one on first use. We don't let them. */
export const isToolMissing = (error: Error & { code?: string; stderr?: string }) =>
  error.code === 'ENOENT' || /corepack|Network access disabled by the environment|execvp\(\) of/i.test(`${error.stderr}${error.message}`)

export type Manager = 'npm' | 'pnpm' | 'yarn' | 'bun'
type Failure = Error & { code?: string; stderr?: string; stdout?: string; cmd?: string; killed?: boolean }

/** Text on its own, or what's true of one named thing (" was NOT checked: ..."), so that many alike can be shown as one. */
export type Warning = string | { name: string; text: string }

/** Why an update couldn't be tested, in words. */
export function whyNot(error: Failure, manager: Manager): string {
  if (/ERESOLVE/.test(error.stderr ?? '')) return 'npm says its dependencies conflict with each other'
  if (manager !== 'npm' && isToolMissing(error)) return `${manager} isn't set up on this Mac`
  if (error.killed) return `${manager} took too long`
  // Yarn and Bun put their reasons in the middle of other output.
  const reason = /(?:YN(?!0000)\d{4}: [│└┌ ]*|^error:? )(.+)/m.exec(`${error.stderr ?? ''}\n${error.stdout ?? ''}`)?.[1]
  if ((manager === 'yarn' || manager === 'bun') && error.cmd) return reason ?? `${manager} couldn't update it`
  return (error.stderr?.trim() || error.message).split('\n')[0]
}

/** A command or online service failed us, unlike a conflict or a package that isn't there, which trying again won't change. */
export const isLookupFailure = (error: Failure) =>
  // Yarn and Bun fail for many reasons that are the project's own, so only count what is clearly the network.
  error.cmd?.includes('sandbox-exec') ? error.killed === true || /ENOTFOUND|ETIMEDOUT|ECONN|EAI_AGAIN|ConnectionRefused|network connection/i.test(`${error.stderr}${error.stdout}`)
  : ('cmd' in error || 'url' in error) && !isToolMissing(error) && !/ERESOLVE|ETARGET|E404|NO_MATCHING_VERSION|FETCH_404/.test(`${error.stderr}${error.message}`)

export const tilde = (path: string) => (path === homedir() || path.startsWith(`${homedir()}/`) ? `~${path.slice(homedir().length)}` : path)

export const isPublicRegistry = (url: unknown) => /^https?:\/\/registry\.(npmjs\.org|yarnpkg\.com)(\/|$)/.test(String(url))
