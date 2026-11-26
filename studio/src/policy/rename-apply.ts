// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// Rename definition (decision 490): what the dialog shows of a change and how it is written. The
// pure part of views/rename-definition.tsx, so it is tested without a page.
import type { LoadedGpo, Policy } from './load'
import { BINDINGS_PATH, renameDefinition, type RenameChange } from './rename-definition'
import { decode, type PolicySource } from './source'
import { assertUnchanged } from './write-guard'

/** policy/bindings.yaml's text as the source has it, or null when it has none. */
export async function readBindings(source: PolicySource): Promise<string | null> {
  const bytes = await source.read(BINDINGS_PATH)
  return bytes ? decode(bytes) : null
}

/** The refusal while the GPO or a link order the rename changes has unsaved drafts; undefined when none. */
export function draftsProblem(policy: Policy, g: LoadedGpo, draft: string | undefined): string | undefined {
  const dirty =
    (draft !== undefined && draft !== g.text) ||
    policy.linkOrders.some((l) => l.order.links.some((x) => x.gpo === g.definition) && l.text !== (l.read ?? l.text))
  return dirty ? 'Save or discard its changes first: the GPO or a link order it changes has unsaved drafts.' : undefined
}

/** What a rename changes, one line each, for the dialog. */
export function renameChanges(policy: Policy, g: LoadedGpo, to: string): string[] {
  const lines = [`Renames ${g.path} to ${to}.yaml`]
  for (const l of policy.linkOrders)
    if (l.order.links.some((x) => x.gpo === g.definition)) lines.push(`Changes the link on ${l.order.scope}`)
  if (g.guid) lines.push(`Moves its binding in ${BINDINGS_PATH} (same GUID)`)
  return lines
}

/** The rename as the dialog shows it: the problems, or the change and its lines. */
export function planRename(
  policy: Policy,
  g: LoadedGpo,
  to: string,
  bindings: string | null,
  draft: string | undefined,
): { problems: string[]; change?: Extract<RenameChange, { ok: true }>; lines: string[] } {
  const drafts = draftsProblem(policy, g, draft)
  const change = renameDefinition(policy, g.definition, to, bindings)
  if (!change.ok) return { problems: drafts ? [...change.problems, drafts] : change.problems, lines: [] }
  return { problems: drafts ? [drafts] : [], change, lines: renameChanges(policy, g, to) }
}

/** Writes every file, then removes the old one: a failure part-way leaves the old file for the admin to see. */
export async function applyRename(source: PolicySource, change: Extract<RenameChange, { ok: true }>): Promise<void> {
  if (!source.write || !source.remove) throw new Error('The folder cannot be written.')
  await assertUnchanged(source, [...change.writes.map((w) => w.path), ...change.removes])
  for (const w of change.writes) await source.write(w.path, w.text)
  for (const path of change.removes) await source.remove(path)
}
