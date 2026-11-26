// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// Saved settings reports: Get-SettingsReport's rows, laid out but never rebuilt by the Studio (D21).
import { checkReportRow } from '@/lib/schemas'
import type { LoadedGpo } from './load'

/**
 * One report row, as the Studio lays it out. GPOHammer's shape is the result schema's
 * `settingsReportRow` (generated `SettingsReportRow`, checked by `checkReportRow`); `Source` and
 * `CatalogVersion` are optional here because a report saved before R6 has neither, and the
 * Studio's own Draft rows (D34) name no source.
 */
export type ReportRow = {
  Definition: string
  Node: string
  Gpmc: string
  Heading: string[]
  Label: string
  Value: unknown
  Display: string
  IsDefault: boolean
  Pointer: string
  EntryId: string
  /** The definition file the row was made from, by path and SHA-256 of its bytes (R6). */
  Source?: { Path: string; Sha256: string } | null
  /** The settings catalog version that labelled the row (R6). */
  CatalogVersion?: string
  /** The ADMX catalog's header hash that labelled the policy options, null with none (R17). */
  AdmxCatalogHash?: string | null
  /** The Studio's own: laid out from a draft by the Studio, not GPOHammer (D34). */
  Draft?: true
  /** The Studio's own: in the draft and not yet saved to the file. */
  Unsaved?: true
}

export type Freshness = { state: 'current' } | { state: 'stale'; why: string } | { state: 'unverified'; why: string }

export type SavedReport = { rows: ReportRow[]; freshness: Freshness }

const isRow = (r: unknown): r is ReportRow => {
  const x = r as ReportRow
  return (
    typeof x === 'object' &&
    x !== null &&
    typeof x.Node === 'string' &&
    typeof x.Gpmc === 'string' &&
    Array.isArray(x.Heading) &&
    typeof x.Label === 'string' &&
    typeof x.Display === 'string'
  )
}

/**
 * Reads a saved report, `Get-SettingsReport`'s rows as a JSON list (`reports/gpos/<definition>.json`),
 * and checks it against the definition it is for (D21). Since R6 every row names the file it was
 * made from (`Source.Sha256`, of the file's bytes) and the catalog version that labelled it; the
 * report is current only when both match. A report saved before R6 names neither, so it is shown
 * as unverified, never as current.
 */
export function readReport(
  json: unknown,
  definitionSha256: string,
  catalogVersion: string,
  /** What the report is made from, for the stale note: a definition, or a blueprint (R11). */
  what = 'definition',
): SavedReport | string {
  if (!Array.isArray(json)) return 'This is not a settings report: it should be a list of rows.'
  if (!json.every(isRow)) return 'This is not a settings report: a row is missing its fields.'
  const rows = json as ReportRow[]
  const named = rows.filter((r) => r.Source !== undefined || r.CatalogVersion !== undefined)
  if (named.length === 0)
    return {
      rows,
      freshness: {
        state: 'unverified',
        why: 'This report was saved by a GPOHammer older than v0.1.0, so it does not name the file it was made from and may be out of date.',
      },
    }
  if (named.length !== rows.length) return 'This is not a settings report: only some rows name their source.'
  const bad = rows.findIndex((r) => !checkReportRow(r).ok)
  if (bad >= 0) return `This is not a settings report: row ${bad + 1} does not match GPOHammer's schema.`

  const hashes = new Set(rows.map((r) => r.Source?.Sha256.toLowerCase() ?? null))
  const versions = new Set(rows.map((r) => r.CatalogVersion))
  if (hashes.size > 1 || versions.size > 1)
    return 'This is not a settings report for one file: its rows name different sources.'
  const [sha] = hashes
  const [version] = versions
  if (sha === null)
    return { rows, freshness: { state: 'unverified', why: 'This report does not name the file it was made from.' } }
  if (sha !== definitionSha256.toLowerCase())
    return { rows, freshness: { state: 'stale', why: `The ${what} has changed since this report was saved.` } }
  if (version !== catalogVersion)
    return {
      rows,
      freshness: {
        state: 'stale',
        why: `This report was made with catalog ${String(version)}; the Studio has ${catalogVersion}.`,
      },
    }
  return { rows, freshness: { state: 'current' } }
}

export type RowGroup = { heading: string[]; rows: ReportRow[] }
export type ReportSection = { node: string; path: string[]; groups: RowGroup[] }
export const SIDES = ['Computer Configuration', 'User Configuration'] as const
export type Side = (typeof SIDES)[number]
export type ReportSide = { side: Side; sections: ReportSection[] }

/** Consecutive rows with the same heading, in the report's order. */
export function groupRows(rows: ReportRow[]): RowGroup[] {
  const groups: RowGroup[] = []
  for (const row of rows) {
    const last = groups.at(-1)
    if (last && last.heading.join('\u0000') === row.Heading.join('\u0000')) last.rows.push(row)
    else groups.push({ heading: row.Heading, rows: [row] })
  }
  return groups
}

/** The Settings tab: each side's rows by the GPMC node they sit under, in the report's order. */
export function settingsSides(rows: ReportRow[]): ReportSide[] {
  return SIDES.map((side) => {
    const nodes = new Map<string, ReportRow[]>()
    for (const row of rows) {
      if (!row.Gpmc.startsWith(`${side} > `)) continue
      nodes.set(row.Node, [...(nodes.get(row.Node) ?? []), row])
    }
    return {
      side,
      sections: [...nodes].map(([node, nodeRows]) => ({
        node,
        path: nodeRows[0].Gpmc.split(' > ').slice(1),
        groups: groupRows(nodeRows),
      })),
    }
  })
}

export const rowsAt = (rows: ReportRow[], node: string) => rows.filter((r) => r.Node === node)

/** Rows to show: a current or unverified report; never a stale one (D21). */
export const usableRows = (g: LoadedGpo): ReportRow[] | undefined =>
  g.report && g.report.freshness.state !== 'stale' ? g.report.rows : undefined
