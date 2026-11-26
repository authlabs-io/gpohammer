// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// Retiring a GPO (decision 491): the file changes the Studio's Delete makes. The definition file
// goes, and its `gpo:` line in every link order that names it. bindings.yaml is not written: apply
// drops the binding when it deletes the GPO. The caller refuses while drafts are unsaved.
import { removeLink } from './link-edit'
import type { Policy } from './load'

export type RetireGpo =
  | {
      ok: true
      /** The link order files rewritten, each with the GPO's line removed and the rest as read. */
      writes: { path: string; text: string }[]
      /** The files to delete: the definition file. */
      removes: string[]
      /** The scope DNs the GPO was linked on. */
      links: string[]
      /** bindings.yaml names it; false means apply never created it, so nothing in the domain goes. */
      bound: boolean
    }
  | { ok: false; problems: string[] }

export function retireGpo(policy: Policy, definition: string): RetireGpo {
  const loaded = policy.gpos.find((g) => g.definition === definition)
  if (!loaded) return { ok: false, problems: [`There is no GPO definition named ${definition}.`] }
  const writes: { path: string; text: string }[] = []
  const links: string[] = []
  for (const l of policy.linkOrders) {
    if (!l.order.links?.some((x) => x.gpo === definition)) continue
    writes.push({ path: l.path, text: removeLink(l.text, definition) })
    links.push(l.order.scope)
  }
  return { ok: true, writes, removes: [loaded.path], links, bound: loaded.guid !== undefined }
}
