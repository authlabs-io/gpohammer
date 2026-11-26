// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// Proposals Propose wrote that Invoke-Proposal has not run yet (decision 500, the trial's finding 6).
import { checkProposal } from '@/lib/schemas'
import { decode, type PolicySource } from './source'

const DIR = '.gpohammer/proposals'
const NAME = /^([0-9a-f]{6})\.json$/

export type PendingProposal =
  | { ok: true; id: string; created: string; branch: string; paths: string[] }
  | { ok: false; id: string; file: string; why: string }

/** The proposal files not run yet, newest first; one that fails its check is listed as unreadable. */
export async function readPendingProposals(source: PolicySource): Promise<PendingProposal[]> {
  const names = (await source.list(DIR)).filter((n) => NAME.test(n)).sort()
  const found: PendingProposal[] = []
  for (const file of names) {
    const id = NAME.exec(file)![1]
    try {
      const bytes = await source.read(`${DIR}/${file}`)
      if (!bytes) continue
      const checked = checkProposal(JSON.parse(decode(bytes)))
      if (!checked.ok) {
        found.push({ ok: false, id, file, why: 'does not match the proposal schema' })
        continue
      }
      const p = checked.value
      found.push({ ok: true, id, created: p.Created, branch: p.Branch, paths: p.Changes.map((c) => c.Path) })
    } catch (e) {
      found.push({ ok: false, id, file, why: e instanceof Error ? e.message : String(e) })
    }
  }
  const when = (p: PendingProposal) => (p.ok ? p.created : '')
  return found.sort((a, b) => when(b).localeCompare(when(a)) || a.id.localeCompare(b.id))
}
