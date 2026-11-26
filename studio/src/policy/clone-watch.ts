// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// The Studio notices the clone changing underneath it (decision 500 items 1, 3). Where it stands
// when loaded (branch, commit) is kept; on window focus the clone is read again and compared, with
// the write guard's record of each file the Studio read or wrote.
import { readGit } from './git-head'
import type { PolicySource } from './source'
import { loadedRecord } from './write-guard'

/** Where the clone stands: its branch (null when detached), the default branch, and its commit. */
export type CloneHead = { branch: string | null; defaultBranch: string; commit: string | null; pushed: boolean }

/** The clone's branch and commit, or null when the source is not a clone (examples, a plain folder). */
export async function readCloneHead(source: PolicySource): Promise<CloneHead | null> {
  // No folders asked for: only the refs are wanted, not the files.
  const read = await readGit(source, [])
  if (!read.ok) return null
  const { branch, defaultBranch, commit, pushed } = read.head
  return { branch, defaultBranch, commit, pushed }
}

/** The header's words for the branch the clone is on. */
export function branchLabel(head: CloneHead): string {
  if (head.branch === null) return 'On a detached commit'
  if (head.branch === head.defaultBranch) return `On ${head.branch} (default)`
  return head.pushed ? `On ${head.branch} (pushed)` : `On ${head.branch} (not pushed)`
}

const same = (a: Uint8Array | null, b: Uint8Array | null) =>
  a === b || (!!a && !!b && a.length === b.length && a.every((x, i) => x === b[i]))

/**
 * What changed in the clone since the Studio loaded it, in words, or null when nothing did (or the
 * source is not a clone). Pass the guarded source, whose record says what each file held.
 */
export async function cloneMoved(source: PolicySource, loaded: CloneHead): Promise<string | null> {
  const now = await readCloneHead(source)
  if (!now) return null
  const what: string[] = []
  if (now.branch !== loaded.branch) what.push(`branch ${loaded.branch ?? 'detached'} to ${now.branch ?? 'detached'}`)
  else if (now.commit !== loaded.commit) what.push('a new commit')
  const files: string[] = []
  for (const [path, bytes] of loadedRecord(source)) {
    if (path.startsWith('.git/')) continue
    if (!same(bytes, await source.read(path))) files.push(path)
  }
  if (files.length > 0) what.push(`files changed: ${files.join(', ')}`)
  return what.length > 0 ? what.join('; ') : null
}
