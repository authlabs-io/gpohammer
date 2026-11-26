// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// Pure parts of the Propose view (decision 500 items 4-7): saving every draft before proposing,
// grouping the changes by GPO, discarding a file back to its last commit, and the target rule.
import type { Change } from './changes'
import { asFileText, saveFile, type SaveResult, type TextCheck } from './save'
import type { PolicySource } from './source'

/** A draft not yet in its file; `read` null when the file is new. */
export type DraftFile = { path: string; read: string | null; text: string; check: TextCheck }

/** Saves each draft in turn, stopping at the first that fails; the message names its file. */
export async function saveAllDrafts(source: PolicySource, drafts: DraftFile[]): Promise<SaveResult> {
  for (const d of drafts) {
    const r = await saveFile(source, d.path, d.read, d.text, d.check)
    if (!r.ok) return { ok: false, message: `${d.path}: ${r.message}` }
  }
  return { ok: true }
}

/** Saved text as it lands in the file, for a draft box after Save all. */
export const savedText = asFileText

export type ChangeGroup = { definition: string | null; changes: Change[] }

/** The changes by GPO definition, then every other file (bindings, links, requests) as one group. */
export function groupChanges(changes: Change[]): ChangeGroup[] {
  const by = new Map<string, Change[]>()
  const other: Change[] = []
  for (const c of changes) {
    const d = /^policy\/gpos\/(.+)\.ya?ml$/.exec(c.path)?.[1]
    if (d) by.set(d, [...(by.get(d) ?? []), c])
    else other.push(c)
  }
  return [
    ...[...by].map(([definition, list]) => ({ definition, changes: list })),
    ...(other.length ? [{ definition: null, changes: other }] : []),
  ]
}

/** Puts a file back to its last commit: HEAD's text, or the file removed when it was added. */
export async function discardChange(source: PolicySource, change: Change): Promise<void> {
  if (change.status === 'added') {
    if (!source.remove) throw new Error(`${source.name} cannot remove ${change.path}.`)
    await source.remove(change.path)
    return
  }
  if (!source.write) throw new Error(`${source.name} is read only.`)
  await source.write(change.path, change.before ?? '')
}

/** Whether a new pull request from main may be chosen: not when a file is also changed on the branch. */
export function targetChoice(
  changes: Change[],
  onBranch: Set<string>,
): { newAllowed: true } | { newAllowed: false; reason: string } {
  const clash = changes.find((c) => onBranch.has(c.path))
  return clash
    ? {
        newAllowed: false,
        reason: `${clash.path} is also changed on this branch: add to its pull request, or wait for it to merge`,
      }
    : { newAllowed: true }
}
