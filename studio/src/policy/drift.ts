// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// The drift view's model (B3): a plan's (or apply's) run result, read with GPOHammer's result
// schema and grouped as GPOHammer's result table groups it: by definition, then the side of the
// GPO a part sits on, then the part. GPOHammer's words: a drift item, its part and subject, an
// unbound GPO (CONTEXT.md at the repo root).
import { describeErrors } from './load'
import type { Catalog } from './catalog'
import type { DriftItem, Refusal, Run, RunResultJson, Value } from '@/generated/result'
import { OLDER_RESULT_MESSAGE, checkRunResult, isOlderResult } from '@/lib/schemas'

export type ReadPlan = { ok: true; run: Run } | { ok: false; message: string; errors?: string[] }

const NOT_A_RUN = {
  Import: 'an import result',
  Validate: 'a validate result',
  Modeling: 'a modeling report',
  Mirror: 'a mirror result',
  Requirements: 'a requirements result',
  Seed: 'a seed result',
  CentralStore: 'a central store result',
} as const

/** Reads a file as a run result: checked by GPOHammer's schema, and a run, not an import or validate. */
export function readPlan(text: string): ReadPlan {
  let json: unknown
  try {
    json = JSON.parse(text.replace(/^﻿/, ''))
  } catch {
    return { ok: false, message: 'This file is not JSON.' }
  }
  if (isOlderResult(json)) return { ok: false, message: OLDER_RESULT_MESSAGE }
  const checked = checkRunResult(json)
  if (!checked.ok)
    return {
      ok: false,
      message: "This file is not a run result GPOHammer's schema accepts.",
      errors: describeErrors(checked.errors).slice(0, 5),
    }
  const result: RunResultJson = checked.value
  if (result.Result !== 'Run')
    return {
      ok: false,
      message: `This is ${NOT_A_RUN[result.Result]}, not a plan or apply run.`,
    }
  return { ok: true, run: result }
}

/** The side of a GPO a part sits on, as GPMC's settings report heads it. */
export type Side = 'Computer Configuration' | 'User Configuration' | 'Group Policy Object'
const SIDES: Side[] = ['Group Policy Object', 'Computer Configuration', 'User Configuration']

export function sideOf(part: string): Side {
  const root = part.split('.')[0]
  return root === 'computer' ? 'Computer Configuration' : root === 'user' ? 'User Configuration' : 'Group Policy Object'
}

/**
 * A part's GPMC path, from the catalog: the path every entry under `$.<part>` shares, so
 * `computer.securityTemplate` reads `… > Security Settings`. The part itself when no entry has it.
 */
export function partLabel(part: string, catalog?: Catalog): string {
  if (!catalog) return part
  const id = `$.${part}`
  const paths = catalog.entries
    .filter((e) => e.id === id || e.id.startsWith(`${id}.`) || e.id.startsWith(`${id}[`))
    .map((e) => catalog.nodes.get(e.node)?.gpmc)
    .filter((p): p is string => !!p)
    .map((p) => p.split(' > '))
  if (paths.length === 0) return part
  const common: string[] = []
  for (let i = 0; paths.every((p) => i < p.length && p[i] === paths[0][i]); i++) common.push(paths[0][i])
  return common.length ? common.join(' > ') : part
}

/** A value as one line: GPOHammer's text where it gives one, else the value itself. */
export function valueText(text: string | null, value: Value): string {
  if (text !== null && text !== '') return text
  if (value === null || value === undefined) return ''
  if (typeof value === 'string') return value
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  return JSON.stringify(value)
}

export type PartGroup = { part: string; items: DriftItem[] }
export type SideGroup = { side: Side; parts: PartGroup[] }
export type DefinitionGroup = { kind: DriftItem['Kind']; definition: string; count: number; sides: SideGroup[] }

/** Drift items by definition (in the run's order), then side, then part. Unbound GPOs are not here. */
export function groupDrift(items: DriftItem[]): DefinitionGroup[] {
  const defs = new Map<string, DefinitionGroup>()
  for (const item of items) {
    if (item.Action === 'Import') continue
    const key = `${item.Kind}\u0000${item.Definition}`
    let def = defs.get(key)
    if (!def) defs.set(key, (def = { kind: item.Kind, definition: item.Definition, count: 0, sides: [] }))
    def.count++
    const side = sideOf(item.Part)
    let s = def.sides.find((x) => x.side === side)
    if (!s) def.sides.push((s = { side, parts: [] }))
    let p = s.parts.find((x) => x.part === item.Part)
    if (!p) s.parts.push((p = { part: item.Part, items: [] }))
    p.items.push(item)
  }
  for (const def of defs.values()) def.sides.sort((a, b) => SIDES.indexOf(a.side) - SIDES.indexOf(b.side))
  return [...defs.values()]
}

/** GPOs in the domain that no definition binds: plan lists each as an `Import` drift item. */
export function unboundGpos(items: DriftItem[]): { id: string; name: string }[] {
  return items
    .filter((d) => d.Action === 'Import')
    .map((d) => ({ id: d.Definition, name: valueText(d.CurrentText, d.Current) || d.Definition }))
}

export type PlanSummary = { tone: 'good' | 'warn' | 'bad'; headline: string; detail: string }

/** What the run found, in a line, as the PR comment says it. */
export function summarize(run: Run): PlanSummary {
  const items = run.Drift.filter((d) => d.Action !== 'Import').length
  const unbound = run.Drift.length - items
  const against = run.Server ? ` against ${run.Server}` : ''
  const unboundWords = unbound ? ` ${unbound} unbound GPO${unbound === 1 ? '' : 's'} besides.` : ''
  const n = (k: number) => `${k} drift item${k === 1 ? '' : 's'}`
  switch (run.Outcome) {
    case 'NoDrift':
      return { tone: 'good', headline: 'No drift', detail: `The domain matches the declarations${against}.` }
    case 'Drift':
      return {
        tone: 'warn',
        headline: 'Drift',
        detail: items
          ? `${n(items)}${against}; apply makes the domain match.${unboundWords}`
          : `Only unbound GPOs${against}: ${unbound} in the domain that no definition binds.`,
      }
    case 'Applied':
      return { tone: 'good', headline: 'Applied', detail: `${run.Write.length} writes${against}; nothing remains.` }
    case 'PartialApply':
      return {
        tone: 'bad',
        headline: 'Partly applied',
        detail: `${run.Write.length} writes${against}, then ${n(run.Remaining.filter((d) => d.Action !== 'Import').length)} remained.`,
      }
    case 'Refused':
      return { tone: 'bad', headline: 'Refused', detail: `GPOHammer refused this ${run.Mode.toLowerCase()}.` }
  }
}

/** A refusal's record (D12): shown with its category and message, never hidden. */
export const refusalOf = (run: Run): NonNullable<Refusal> | null => run.Refusal
