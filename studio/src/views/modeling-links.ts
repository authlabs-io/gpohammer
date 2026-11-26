// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// What the modeling view links to and shows per row (decision 472), apart from its components.
import type { ModelingGpo } from '@/generated/result'
import type { ModelingRow } from '@/policy/modeling'
import type { Selection } from './selection'

/** The Selection a setting row opens: its GPO's definition at the setting; none for a GPO this folder lacks. */
export function rowTarget(row: ModelingRow, known: ReadonlySet<string>, n: number): Selection | undefined {
  return row.Gpo !== null && known.has(row.Gpo)
    ? { kind: 'gpo', definition: row.Gpo, focus: { entry: row.EntryId, node: row.Node, n } }
    : undefined
}

/** A GPO's Selection, none for a foreign GPO or a definition this folder lacks. */
export function gpoTarget(gpo: ModelingGpo, known: ReadonlySet<string>): Selection | undefined {
  return !gpo.Foreign && gpo.Name !== null && known.has(gpo.Name) ? { kind: 'gpo', definition: gpo.Name } : undefined
}

/** A path's rows as the report shows them (a default left out, as the Markdown does), under their item's heading. */
export type RowRun = { heading: string; rows: ModelingRow[] }
export function rowRuns(rows: ModelingRow[]): RowRun[] {
  const runs: RowRun[] = []
  for (const row of rows.filter((r) => !r.IsDefault)) {
    const heading = row.Heading.length > 0 ? row.Heading[row.Heading.length - 1] : ''
    const last = runs[runs.length - 1]
    if (last && last.heading === heading && last.rows[0].Gpo === row.Gpo && last.rows[0].Key === row.Key)
      last.rows.push(row)
    else runs.push({ heading, rows: [row] })
  }
  return runs
}
