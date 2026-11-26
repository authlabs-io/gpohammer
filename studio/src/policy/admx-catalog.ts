// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// GPOHammer's ADMX catalog: every Administrative Templates policy in the central store, one per
// side, with its options (R13). Export-AdmxCatalog writes it to `.gpohammer/admx-catalog.json` as
// JSON Lines: a header line, then one entry per line. Each line is checked on its own against
// src/schema/admx-catalog.schema.json in GPOHammer.
import type { ErrorObject } from 'ajv/dist/2020'
import type { AdmxCatalogEntry, AdmxCatalogHeader } from '@/generated/admx-catalog'
import { checkAdmxCatalogLine } from '@/lib/schemas'
import { decode, type PolicySource } from './source'

export type { AdmxCatalogElement, AdmxCatalogEntry, AdmxCatalogHeader } from '@/generated/admx-catalog'

/** A line the reader could not take, by its 1-based line number in the file. */
export type AdmxCatalogProblem = { line: number; message: string; errors?: ErrorObject[] }

export type AdmxCatalog = {
  /** Display data only: the store path and times are as the exporter saw them. */
  header: AdmxCatalogHeader | undefined
  entries: AdmxCatalogEntry[]
  problems: AdmxCatalogProblem[]
}

/**
 * Reads the catalog's text. A bad line is a problem to show, never a throw (D12); the good lines
 * are still returned. The header must be the first line and must count the entries that follow.
 */
export function parseAdmxCatalog(text: string): AdmxCatalog {
  const catalog: AdmxCatalog = { header: undefined, entries: [], problems: [] }
  const lines = text.split('\n')
  lines.forEach((raw, i) => {
    const line = i + 1
    if (raw.trim() === '') return
    let data: unknown
    try {
      data = JSON.parse(raw)
    } catch (e) {
      catalog.problems.push({ line, message: `not JSON: ${(e as Error).message}` })
      return
    }
    const checked = checkAdmxCatalogLine(data)
    if (!checked.ok) {
      catalog.problems.push({ line, message: 'does not match the ADMX catalog schema', errors: checked.errors })
      return
    }
    const value = checked.value
    if ('kind' in value) {
      if (line !== 1 || catalog.header) catalog.problems.push({ line, message: 'a header that is not the first line' })
      else catalog.header = value
    } else {
      catalog.entries.push(value)
    }
  })
  if (!catalog.header) catalog.problems.push({ line: 1, message: 'no header line' })
  else if (catalog.header.policies !== catalog.entries.length)
    catalog.problems.push({
      line: 1,
      message: `the header counts ${catalog.header.policies} policies, the file holds ${catalog.entries.length}`,
    })
  return catalog
}

/** The entry for a policy (`<admx file>:<policy name>`) on one side, if the catalog has it. */
export function findAdmxPolicy(
  catalog: AdmxCatalog,
  policy: string,
  side: AdmxCatalogEntry['side'],
): AdmxCatalogEntry | undefined {
  return catalog.entries.find((e) => e.policy === policy && e.side === side)
}

/** Where Export-AdmxCatalog writes the catalog in a clone: beside policy/, kept out of git. */
export const ADMX_CATALOG = '.gpohammer/admx-catalog.json'

/** The catalog in the opened folder, or null when it has none (the admin has not built it). */
export async function loadAdmxCatalog(source: PolicySource): Promise<AdmxCatalog | null> {
  const bytes = await source.read(ADMX_CATALOG)
  return bytes ? parseAdmxCatalog(decode(bytes)) : null
}

/** True when the Studio may offer the policy to declare: import takes it. */
export const isOffered = (entry: AdmxCatalogEntry): boolean => entry.unsupported.length === 0
