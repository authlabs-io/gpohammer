// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// The text a saved report was made from, kept in the browser for a report that cannot say so itself
// (D41). After a save the file and its report differ; without this a reload would take the report
// for the new file. Kept per folder and definition, with a fingerprint of the report's rows, so a
// report GPOHammer makes again drops it. Browser storage may be missing: then nothing is kept.
import type { ReportBase } from '@/policy/draft-rows'
import type { ReportRow } from '@/policy/report'

type Kept = { report: string; text: string }
const key = (folder: string) => `studio.report-bases.${folder}`

/** A short fingerprint of a report's rows (FNV-1a over their JSON). */
export function fingerprint(rows: ReportRow[]): string {
  const s = JSON.stringify(rows)
  let h = 0x811c9dc5
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 0x01000193)
  return `${rows.length}-${(h >>> 0).toString(16)}`
}

function readAll(folder: string): Record<string, Kept> {
  try {
    return JSON.parse(localStorage.getItem(key(folder)) ?? '{}') as Record<string, Kept>
  } catch {
    return {}
  }
}

/** The kept base for a definition, when it was kept for these very rows. */
export function keptBase(folder: string, definition: string, rows: ReportRow[]): ReportBase | undefined {
  const kept = readAll(folder)[definition]
  return kept && kept.report === fingerprint(rows) ? { rows, text: kept.text } : undefined
}

/** Keeps a base, or forgets it (undefined) once the report holds for the file again. */
export function keepBase(folder: string, definition: string, base: ReportBase | undefined) {
  try {
    const all = readAll(folder)
    if (base) all[definition] = { report: fingerprint(base.rows), text: base.text }
    else delete all[definition]
    if (Object.keys(all).length) localStorage.setItem(key(folder), JSON.stringify(all))
    else localStorage.removeItem(key(folder))
  } catch {
    // No browser storage: the base lasts only as long as the page.
  }
}
