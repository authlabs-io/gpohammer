// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// Rename definition (decision 490): the file changes it makes. A bound definition's file gets its new
// name, its one key in policy/bindings.yaml moves (same GUID), and every link order's `gpo:` follows,
// all in one change. GPOHammer is unchanged: its refusal of a forgotten rename stays (ADR-0004 rule 8).
// Pure: the caller writes and removes, and refuses while drafts are unsaved, as this reads the files as read.
import { renameLinkGpo } from './link-edit'
import type { Policy } from './load'
import { DEFINITION_NAME } from './new-gpo'

export type RenameChange =
  { ok: true; writes: { path: string; text: string }[]; removes: string[] } | { ok: false; problems: string[] }

export const BINDINGS_PATH = 'policy/bindings.yaml'

/** Ordinal, as [System.StringComparer]::Ordinal sorts in Set-BindingsFile: by UTF-16 code unit. */
const ordinal = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0)

const ENTRY = /^ {2}([^:\s]+): (.+)$/

/**
 * Moves one key of the `gpo:` section in bindings.yaml's text, keeping its value as written, to its place
 * in ordinal order: the file stays in the one canonical form apply writes (ADR-0004 rule 5), and every
 * other line, an orphan's binding included, stays as it was. Undefined when the section has no such key.
 */
export function moveBindingKey(
  text: string,
  from: string,
  to: string,
  section: 'gpo' | 'reference' = 'gpo',
): string | undefined {
  const lines = text.replace(/\r\n/g, '\n').split('\n')
  const start = lines.indexOf(`${section}:`)
  if (start < 0) return undefined
  let end = start + 1
  while (end < lines.length && ENTRY.test(lines[end])) end++
  const entries = lines.slice(start + 1, end)
  const at = entries.findIndex((l) => ENTRY.exec(l)?.[1] === from)
  if (at < 0) return undefined
  const value = ENTRY.exec(entries[at])![2]
  entries.splice(at, 1)
  const before = entries.findIndex((l) => ordinal(ENTRY.exec(l)![1], to) > 0)
  entries.splice(before < 0 ? entries.length : before, 0, `  ${to}: ${value}`)
  return [...lines.slice(0, start + 1), ...entries, ...lines.slice(end)].join('\n')
}

/** The names bindings.yaml's text binds under `gpo:` and `reference:`, orphans included. */
function boundGpoNames(text: string): string[] {
  const lines = text.replace(/\r\n/g, '\n').split('\n')
  const names: string[] = []
  for (const section of ['gpo:', 'reference:']) {
    const start = lines.indexOf(section)
    for (let i = start + 1; start >= 0 && i < lines.length; i++) {
      const m = ENTRY.exec(lines[i])
      if (!m) break
      names.push(m[1])
    }
  }
  return names
}

/**
 * Why a definition cannot be renamed, or the writes and removals that rename it. `bindings` is
 * policy/bindings.yaml's text as read, or null when the clone has none.
 */
export function renameDefinition(policy: Policy, from: string, to: string, bindings: string | null): RenameChange {
  const problems: string[] = []
  const gpo = policy.gpos.find((g) => g.definition === from)
  if (!gpo) problems.push(`There is no GPO definition called ${from}.`)
  if (to === from) problems.push('The new name is the one it has.')
  else if (!DEFINITION_NAME.test(to)) problems.push('A definition name is 1 to 64 characters of a-z, 0-9 and -.')
  else if (policy.gpos.some((g) => g.definition === to)) problems.push(`${to} is already a definition name.`)
  else if (bindings !== null && boundGpoNames(bindings).includes(to))
    problems.push(`${to} is still bound in policy/bindings.yaml, to a GPO whose definition was deleted.`)
  if (problems.length || !gpo) return { ok: false, problems }

  const writes = [{ path: `policy/gpos/${to}.yaml`, text: gpo.text }]
  for (const l of policy.linkOrders)
    if (l.order.links.some((x) => x.gpo === from))
      writes.push({ path: l.path, text: renameLinkGpo(l.read ?? l.text, from, to) })
  if (gpo.guid) {
    // A reference GPO is bound under `reference:`; the other section is tried too, as an import may have
    // written it under `gpo:` (decision 572).
    const sections = gpo.gpo.reference ? (['reference', 'gpo'] as const) : (['gpo', 'reference'] as const)
    const moved =
      bindings === null ? undefined : sections.map((s) => moveBindingKey(bindings, from, to, s)).find((m) => m)
    if (moved === undefined)
      return { ok: false, problems: [`policy/bindings.yaml does not list ${from}; reopen the folder.`] }
    writes.push({ path: BINDINGS_PATH, text: moved })
  }
  return { ok: true, writes, removes: [gpo.path] }
}
