// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// An Administrative Templates policy's options in the Settings tab named as GPOHammer's report names
// them with the clone's ADMX catalog (D50, D65): by the dialog's label (`IPv4 filter:`), and a
// drop-down's value by its value's label. A row GPOHammer labelled with this same catalog (its
// AdmxCatalogHash, R17) is kept as it is; a row labelled with no catalog or another one, and the
// Studio's Draft rows, are labelled here the way GPOHammer would. Rows of a policy the catalog does
// not have stay as they are.
import type { AdmxCatalog, AdmxCatalogElement, AdmxCatalogEntry } from './admx-catalog'
import type { ReportRow } from './report'

/** A row of a policy's option: its side, the policy's place, and the option's id. */
const OPTION = /^\/(computer|user)\/policies\/(\d+)\/elements\/([^/]+)$/

/**
 * An option named in a sentence, as a form's message: the dialog's label without the colon or stop
 * it ends a line with. The Settings tab uses the label as it is, as GPOHammer's report does.
 */
export const optionLabel = (el: AdmxCatalogElement) =>
  el.label && el.label !== el.element ? el.label.replace(/\s*[.:]$/, '') : el.element

/**
 * True when GPOHammer labelled the row with this catalog (R17), so its words stand. A Draft row is
 * the Studio's, even where it kept a GPOHammer row's fields with a new value.
 */
const labelledWith = (r: ReportRow, admx: AdmxCatalog) =>
  !r.Draft && !!r.AdmxCatalogHash && r.AdmxCatalogHash.toUpperCase() === admx.header?.hash.toUpperCase()

/** The rows with each policy option named as GPOHammer names it with this catalog. */
export function withAdmxWords(rows: ReportRow[], admx: AdmxCatalog | null | undefined): ReportRow[] {
  if (!admx || !rows.some((r) => OPTION.test(r.Pointer) && !labelledWith(r, admx))) return rows
  // Which policy stands at each place: from the rows' own Policy row.
  const policies = new Map<string, AdmxCatalogEntry | undefined>()
  for (const r of rows) {
    const m = /^\/(computer|user)\/policies\/(\d+)\/policy$/.exec(r.Pointer)
    if (m && typeof r.Value === 'string')
      policies.set(
        `${m[1]}/${m[2]}`,
        admx.entries.find((e) => e.side === m[1] && e.policy === r.Value),
      )
  }
  return rows.map((r) => {
    if (labelledWith(r, admx)) return r
    const m = OPTION.exec(r.Pointer)
    const el = m && policies.get(`${m[1]}/${m[2]}`)?.elements.find((x) => x.element === decode(m[3]))
    if (!el) return r
    const value = el.type === 'choice' ? el.values.find((v) => v.value === r.Value)?.label : undefined
    return { ...r, Label: el.label, ...(value !== undefined && { Display: value }) }
  })
}

const decode = (k: string) => k.replace(/~1/g, '/').replace(/~0/g, '~')
