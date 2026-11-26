// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// What Propose holds (B9, D72): each file under policy/ and requests/ that differs from the clone's
// last commit, the way `git status` would list it, and the git commands that propose it.
import { blobId, readGit, type GitHead } from './git-head'
import { decode, type PolicySource } from './source'

export type Change = {
  path: string
  status: 'added' | 'modified' | 'deleted'
  /** The text at HEAD, LF line ends; null for an added file. */
  before: string | null
  /** The text in the folder, LF line ends; null for a deleted file. */
  after: string | null
}

export type Changes = { ok: true; head: GitHead; changes: Change[] } | { ok: false; message: string }

/** The folders the Studio writes: GPOHammer's declarations and blueprint requests (D1, D70). */
export const PROPOSED = ['policy', 'requests']

/** GPOHammer's folders under policy/, looked in even when HEAD has none of them yet. */
const KNOWN = ['policy/gpos', 'policy/links', 'policy/wmi-filters', 'policy/certificates']

const lf = (t: string) => t.replace(/\r\n/g, '\n')

/**
 * Lists the folder's changes against HEAD. The folders looked in are those HEAD has under policy/
 * and requests/, those two and GPOHammer's own folders: a file in any other folder new since HEAD
 * is not seen. A file that differs only by CRLF line ends (git's autocrlf) is unchanged.
 */
export async function readChanges(source: PolicySource): Promise<Changes> {
  const git = await readGit(source, PROPOSED)
  if (!git.ok) return git
  const { head } = git
  const dirs = new Set([...PROPOSED, ...KNOWN])
  for (const path of head.files.keys()) dirs.add(path.slice(0, path.lastIndexOf('/')))
  const here = new Set<string>()
  for (const dir of dirs) for (const name of await source.list(dir)) here.add(`${dir}/${name}`)

  const changes: Change[] = []
  for (const path of [...new Set([...head.files.keys(), ...here])].sort()) {
    const id = head.files.get(path)
    const bytes = here.has(path) ? await source.read(path) : null
    if (!bytes) {
      if (id) changes.push({ path, status: 'deleted', before: lf(decode(await git.blob(id))), after: null })
      continue
    }
    if (!id) {
      changes.push({ path, status: 'added', before: null, after: lf(decode(bytes)) })
      continue
    }
    if ((await blobId(bytes)) === id) continue
    const before = lf(decode(await git.blob(id)))
    const after = lf(decode(bytes))
    if (before !== after) changes.push({ path, status: 'modified', before, after })
  }
  return { ok: true, head, changes }
}

/** A branch name for the change: `studio/`, the definitions or requests it touches, and the proposal's id. */
export function branchName(changes: Change[], id?: string): string {
  const names = [
    ...new Set(
      changes.map((c) =>
        c.path
          .split('/')
          .pop()!
          .replace(/\.(ya?ml|json)$/, '')
          .toLowerCase(),
      ),
    ),
  ]
  const words = names.length === 1 ? names[0] : names.length ? `${names[0]}-and-${names.length - 1}-more` : 'change'
  const slug = words.replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '')
  return `studio/${slug}${id ? `-${id}` : ''}`
}

/**
 * The git and gh commands that propose the changes from the clone's root: a new branch when HEAD is
 * the default branch or detached, the changed paths staged by name, a commit, a rebase onto the
 * default branch's latest (so the PR's plan sees today's main), a push and the PR. In git-push there
 * is no branch and no PR: the commit goes to the default branch.
 */
export function proposeCommands(
  mode: 'git-push' | 'git-pr',
  head: GitHead,
  changes: Change[],
  branch: string,
  message: string,
  title: string,
  notes: string,
  target: 'new' | 'branch' = 'branch',
): string {
  const onDefault = !head.branch || head.branch === head.defaultBranch
  const fromMain = !onDefault && target === 'new'
  const pushed = onDefault || fromMain ? branch : head.branch!
  const quote = (s: string) => `'${s.replace(/'/g, "''")}'`
  if (mode === 'git-push')
    return [
      `git add -A -- ${changes.map((c) => quote(c.path)).join(' ')}`,
      `git commit -m ${quote(message)}`,
      `git pull --rebase origin ${head.defaultBranch}`,
      `git push origin ${head.defaultBranch}`,
    ].join('\n')
  return [
    ...(onDefault ? [`git switch -c ${pushed}`] : []),
    ...(fromMain
      ? [`git fetch origin ${head.defaultBranch}`, `git switch -c ${pushed} origin/${head.defaultBranch}`]
      : []),
    `git add -A -- ${changes.map((c) => quote(c.path)).join(' ')}`,
    `git commit -m ${quote(message)}`,
    `git pull --rebase origin ${head.defaultBranch}`,
    `git push -u origin ${pushed}`,
    `gh pr create --title ${quote(title)} --body ${quote(notes)} --base ${head.defaultBranch}`,
  ].join('\n')
}

/** A first commit message: what changed, by file. */
export function commitMessage(changes: Change[]): string {
  if (changes.length === 1) {
    const c = changes[0]
    const verb = { added: 'Add', modified: 'Change', deleted: 'Remove' }[c.status]
    return `${verb} ${c.path}`
  }
  return `Change ${changes.length} policy files`
}
