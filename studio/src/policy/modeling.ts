// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// The modeling view's model (decision 472): a modeling report, read with GPOHammer's result schema
// and grouped as `ConvertTo-ModelingReportMarkdown` groups it (src/render/ModelingReportMarkdown.ps1):
// per side, the GPOs in precedence, the dropped ones with their reason, and the winning settings by
// GPMC path. GPOHammer's words: a modeling report, a dropped GPO, a foreign GPO, a list item.
import { describeErrors } from './load'
import type { ReportRow } from './report'
import type { Modeling, ModelingGpo, ModelingSetting, RunResultJson } from '@/generated/result'
import { OLDER_RESULT_MESSAGE, checkRunResult, isOlderResult } from '@/lib/schemas'

export type ReadModeling = { ok: true; report: Modeling } | { ok: false; message: string; errors?: string[] }

const NOT_MODELING = {
  Run: 'a plan or apply run',
  Import: 'an import result',
  Validate: 'a validate result',
  Mirror: 'a mirror result',
  Requirements: 'a requirements result',
  Seed: 'a seed result',
  CentralStore: 'a central store result',
} as const

/** Reads a file as a modeling report: checked by GPOHammer's schema, and a modeling report, not another result. */
export function readModeling(text: string): ReadModeling {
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
      message: "This file is not a result GPOHammer's schema accepts.",
      errors: describeErrors(checked.errors).slice(0, 5),
    }
  const result: RunResultJson = checked.value
  if (result.Result !== 'Modeling')
    return { ok: false, message: `This is ${NOT_MODELING[result.Result]}, not a modeling report.` }
  return { ok: true, report: result }
}

/** A scope as GPMC shows it: an OU by its name, the domain by its DNS name, a site as `site <name>`. */
export function scopeName(dn: string): string {
  const ou = /^OU=(?:\\.|[^,\\])+/.exec(dn)
  if (ou) return ou[0]
  if (/^DC=[^,]+(?:,DC=[^,]+)*$/.test(dn))
    return dn
      .split(',')
      .map((p) => p.slice(3))
      .join('.')
  const site = /^CN=([^,]+),CN=Sites,CN=Configuration,/.exec(dn)
  return site ? `site ${site[1]}` : dn
}

/** A GPO as the admin names it: a foreign GPO has no definition name here, so its id and domain. */
export function gpoName(gpo: Pick<ModelingGpo, 'Foreign' | 'GpoId' | 'Domain' | 'Name'>): string {
  return gpo.Foreign ? `${gpo.GpoId} from ${gpo.Domain}` : (gpo.Name ?? '')
}

/** Why a GPO was dropped, in plain words. */
export function reasonText(gpo: Pick<ModelingGpo, 'Reason' | 'Group' | 'Side'>): string {
  switch (gpo.Reason) {
    case 'LinkDisabled':
      return 'link disabled'
    case 'Blocked':
      return 'blocked by Block Inheritance'
    case 'NotFiltered':
      return 'not in Security Filtering'
    case 'Denied':
      return `denied to ${gpo.Group ?? ''}`
    case 'SideDisabled':
      return `${gpo.Side.toLowerCase()} settings disabled`
    case 'AllDisabled':
      return 'all settings disabled'
    case 'LinkedAgain':
      return 'linked again higher up'
    default:
      return gpo.Reason ?? ''
  }
}

/** A settings report row of a modeling report, with what its setting says: the winning GPO and its WMI filter. */
export type ModelingRow = ReportRow & {
  Gpo: string | null
  Condition: string | null
  Kind: ModelingSetting['Kind']
  Key: string
  RunOrder: number | null
}

export type PathGroup = { path: string; rows: ModelingRow[] }

export type ModelingSide = {
  side: 'Computer' | 'User'
  applied: ModelingGpo[]
  dropped: ModelingGpo[]
  paths: PathGroup[]
}

const SIDE_PREFIX = /^(?:Computer|User) Configuration > /
const ORDER = / \(Order: \d+\)$/

/**
 * Per side that has a subject: applied GPOs by precedence, dropped ones in file order, and the
 * winning settings grouped by GPMC path (the side left out) in file order. A list item is numbered
 * in the order it runs among its path's items, across every GPO (decision 471), so each of its rows
 * has its `(Order: n)` renumbered; the file's own numbers are each GPO's.
 */
export function modelingSides(report: Modeling): ModelingSide[] {
  const present = (['Computer', 'User'] as const).filter((s) => report[s] !== null)
  return present.map((side) => {
    const gpos = report.Gpo.filter((g) => g.Side === side)
    const applied = gpos.filter((g) => g.Applies).sort((a, b) => (a.Precedence ?? 0) - (b.Precedence ?? 0))
    const dropped = gpos.filter((g) => !g.Applies)
    const paths = new Map<string, ModelingRow[]>()
    const items = new Map<string, number>()
    for (const setting of report.Setting.filter((s) => s.Side === side)) {
      const rows = setting.Row as unknown as ReportRow[]
      let order = ''
      if (setting.Kind === 'List') {
        const first = rows.find((r) => !r.IsDefault)
        if (first) {
          const key = first.Gpmc.replace(SIDE_PREFIX, '')
          const n = (items.get(key) ?? 0) + 1
          items.set(key, n)
          order = ` (Order: ${n})`
        }
      }
      for (const row of rows) {
        const path = row.Gpmc.replace(SIDE_PREFIX, '')
        const heading = order ? row.Heading.map((h) => h.replace(ORDER, order)) : row.Heading
        const made: ModelingRow = {
          ...row,
          Heading: heading,
          Gpo: setting.Gpo,
          Condition: setting.Condition,
          Kind: setting.Kind,
          Key: setting.Key,
          RunOrder: setting.RunOrder,
        }
        const list = paths.get(path)
        if (list) list.push(made)
        else paths.set(path, [made])
      }
    }
    return { side, applied, dropped, paths: [...paths].map(([path, rows]) => ({ path, rows })) }
  })
}
