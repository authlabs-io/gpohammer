// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// Delete in the GPO menu (decision 491): what the dialog shows of a retirement and how it is
// written. The pure part of views/retire-gpo.tsx, so it is tested without a page.
import { DEFAULT_GPO_REFUSAL, isDefaultGpo } from './default-gpos'
import type { LoadedGpo, Policy } from './load'
import { draftsProblem } from './rename-apply'
import { retireGpo, type RetireGpo } from './retire-gpo'
import type { PolicySource } from './source'
import { assertUnchanged } from './write-guard'

/** GPMC's question, as the dialog asks it. */
export const RETIRE_QUESTION = 'Do you want to delete this GPO and all links to it in this domain?'

const BOUND_NOTE =
  "When this change is applied, GPOHammer deletes the GPO from the domain, without a backup. In a git working mode the pull request's history keeps its definition; in folder mode apply first writes it to .gpohammer\\retired\\ in the policy folder."
const UNBOUND_NOTE =
  "policy/bindings.yaml does not bind it, so GPOHammer deletes nothing in the domain (it never deletes a GPO it has no binding for). If apply has already created it, merge the 'Bind the GPOs apply created' pull request first, then delete it."

/** The retirement as the dialog shows it: the problems, or the change, the scopes and what follows. */
export function planRetire(
  policy: Policy,
  g: LoadedGpo,
  draft: string | undefined,
): { problems: string[]; change?: Extract<RetireGpo, { ok: true }>; links: string[]; note: string } {
  if (isDefaultGpo(g.guid)) return { problems: [DEFAULT_GPO_REFUSAL], links: [], note: '' }
  const drafts = draftsProblem(policy, g, draft)
  const change = retireGpo(policy, g.definition)
  if (!change.ok) return { problems: drafts ? [...change.problems, drafts] : change.problems, links: [], note: '' }
  return {
    problems: drafts ? [drafts] : [],
    change,
    links: change.links,
    note: change.bound ? BOUND_NOTE : UNBOUND_NOTE,
  }
}

/** Writes each link order, then removes the definition: a failure part-way leaves the file for the admin to see. */
export async function applyRetire(source: PolicySource, change: Extract<RetireGpo, { ok: true }>): Promise<void> {
  if (!source.write || !source.remove) throw new Error('The folder cannot be written.')
  await assertUnchanged(source, [...change.writes.map((w) => w.path), ...change.removes])
  for (const w of change.writes) await source.write(w.path, w.text)
  for (const path of change.removes) await source.remove(path)
}
