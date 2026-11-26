// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// An Administrative Templates policy's form, without React (D40): what it starts with and what it
// writes into the GPO's `policies` list. The options come from GPOHammer's ADMX catalog (R13); a
// value the admin did not change keeps its YAML as written (D39).
import type { AdmxCatalogElement, AdmxCatalogEntry } from './admx-catalog'
import type { Catalog, CatalogSetting } from './catalog'
import { addItem, itemAt, itemCount, replaceItem } from './edit'
import { toPointer } from './draft-rows'
import { optionLabel } from './admx-words'

/** A policy as a definition holds it. */
export type PolicyItem = {
  policy: string
  display: string
  state: 'Enabled' | 'Disabled'
  elements?: Record<string, unknown>
}

/** A map element's rows as typed: name and data. */
export type Pairs = [string, string][]

/** What one option's control holds: text (a box, a drop-down, lines), a check box, or a table. */
export type ElementRaw = string | boolean | Pairs

export type AdmxFormState = { state: 'Enabled' | 'Disabled'; raw: Record<string, ElementRaw> }

/** The settings catalog's setting for one side's ADMX policies: `$.computer.policies`. */
export const policySetting = (catalog: Catalog, side: AdmxCatalogEntry['side']): CatalogSetting | undefined =>
  catalog.settings.find((s) => s.entry.id === `$.${side}.policies`)

/** True for a side's ADMX policies setting. */
export const isPolicySetting = (s: CatalogSetting) => /^\$\.(computer|user)\.policies$/.test(s.entry.id)

/** The policies a side declares, as plain data, by place. */
export function policiesIn(text: string, setting: CatalogSetting): PolicyItem[] {
  const n = itemCount(text, setting)
  return Array.from({ length: n }, (_, i) => itemAt(text, setting, i) as PolicyItem)
}

/** Where the text declares a policy, or -1. A GPO sets each policy once. */
export const policyIndex = (text: string, setting: CatalogSetting, policy: string) =>
  policiesIn(text, setting).findIndex((p) => p?.policy?.toLowerCase() === policy.toLowerCase())

/** A value as its control holds it; undefined when it has no use there. */
export function rawOf(el: AdmxCatalogElement, v: unknown): ElementRaw | undefined {
  if (v === undefined || v === null) return undefined
  switch (el.type) {
    case 'boolean':
      return typeof v === 'boolean' ? v : undefined
    case 'map':
      return v && typeof v === 'object' && !Array.isArray(v)
        ? Object.entries(v as Record<string, unknown>).map(([k, x]) => [k, String(x)] as [string, string])
        : undefined
    case 'list':
      return Array.isArray(v) ? v.map(String).join('\n') : typeof v === 'string' ? v : undefined
    default:
      return typeof v === 'object' ? undefined : String(v)
  }
}

/** What a control starts with for a new policy: GPMC's default, else empty. */
function fresh(el: AdmxCatalogElement): ElementRaw {
  if (el.type === 'boolean') return el.default ?? false
  if (el.type === 'map') return []
  if ('default' in el && el.default !== undefined) return String(el.default)
  return ''
}

/** The form for a policy: as the item declares it when given, else Enabled with GPMC's defaults. */
export function admxStart(entry: AdmxCatalogEntry, item?: PolicyItem): AdmxFormState {
  const raw: Record<string, ElementRaw> = {}
  for (const el of entry.elements) raw[el.element] = rawOf(el, item?.elements?.[el.element]) ?? fresh(el)
  return { state: item?.state ?? 'Enabled', raw }
}

/** Lines of a box, empty ones dropped. */
const linesOf = (text: string) =>
  text
    .split('\n')
    .map((l) => l.replace(/\r$/, ''))
    .filter((l) => l.trim() !== '')

/** An option's value from its control, or why it cannot be one. */
export function elementValue(
  el: AdmxCatalogElement,
  raw: ElementRaw | undefined,
): { ok: true; value: unknown } | { ok: false; message: string } {
  // The option named as the dialog labels it; a label ending in a stop or colon needs none of its own.
  const bad = (message: string) => ({
    ok: false as const,
    message: `${optionLabel(el)}: ${message}`,
  })
  switch (el.type) {
    case 'boolean':
      return { ok: true, value: raw === true }
    case 'string': {
      const s = typeof raw === 'string' ? raw : ''
      if (el.maxLength !== undefined && s.length > el.maxLength) return bad(`at most ${el.maxLength} characters.`)
      return { ok: true, value: s }
    }
    case 'choice': {
      const s = typeof raw === 'string' ? raw : ''
      if (!el.values.some((v) => v.value === s)) return bad('pick one.')
      return { ok: true, value: s }
    }
    case 'integer': {
      const s = typeof raw === 'string' ? raw.trim() : ''
      if (!/^-?\d+$/.test(s)) return bad('a whole number is needed.')
      const n = Number(s)
      if (n < el.minimum || n > el.maximum) return bad(`from ${el.minimum} to ${el.maximum}.`)
      return { ok: true, value: n }
    }
    case 'list': {
      const lines = linesOf(typeof raw === 'string' ? raw : '')
      if (lines.length < el.minItems)
        return bad(el.minItems === 1 ? 'at least one line is needed.' : `at least ${el.minItems} lines are needed.`)
      if (el.maxItems !== undefined && lines.length > el.maxItems) return bad(`at most ${el.maxItems} lines.`)
      const long = el.maxLength !== undefined && lines.find((l) => l.length > el.maxLength!)
      if (long) return bad(`a line is longer than ${el.maxLength} characters.`)
      if (el.duplicates === 'refused') {
        const seen = new Set<string>()
        for (const l of lines) {
          if (seen.has(l.toLowerCase())) return bad(`“${l}” is listed twice.`)
          seen.add(l.toLowerCase())
        }
      }
      return { ok: true, value: lines }
    }
    case 'map': {
      const rows = (Array.isArray(raw) ? raw : []).filter(([k, v]) => k.trim() !== '' || v.trim() !== '')
      const out: Record<string, string> = {}
      const seen = new Set<string>()
      for (const [k, v] of rows) {
        if (k.trim() === '') return bad(`an entry with data “${v}” has no name.`)
        if (v === '') return bad(`“${k}” has no data.`)
        if (seen.has(k.toLowerCase())) return bad(`“${k}” is listed twice.`)
        seen.add(k.toLowerCase())
        out[k] = v
      }
      if (rows.length < el.minProperties)
        return bad(
          el.minProperties === 1 ? 'at least one entry is needed.' : `at least ${el.minProperties} entries are needed.`,
        )
      return { ok: true, value: out }
    }
    default:
      return bad('this kind of option cannot be declared.')
  }
}

const same = (a: unknown, b: unknown) => a === b || JSON.stringify(a) === JSON.stringify(b)

/** A control left as it started, compared as the control holds it. */
const unchanged = (el: AdmxCatalogElement, raw: ElementRaw | undefined, was: unknown) =>
  was !== undefined && same(raw, rawOf(el, was))

export type AdmxResult = { ok: true; text: string; at: string } | { ok: false; message: string }

/**
 * The definition with the policy written in: added at the end of the side's policies, or, given
 * `index`, changed where it stands. Not checked against the schema.
 */
export function admxApply(
  entry: AdmxCatalogEntry,
  setting: CatalogSetting,
  text: string,
  state: AdmxFormState,
  index?: number,
): AdmxResult {
  const was = index === undefined ? undefined : (itemAt(text, setting, index) as PolicyItem | undefined)
  if (index !== undefined && !was) return { ok: false, message: `${setting.entry.label} has no item ${index + 1}.` }
  if (index === undefined && policyIndex(text, setting, entry.policy) >= 0)
    return { ok: false, message: `This GPO already sets ${entry.label}. Edit it in the Settings tab.` }
  const item: PolicyItem = {
    policy: was?.policy ?? entry.policy,
    // The store's words: a definition whose display no longer matches the store is refused.
    display: entry.display,
    state: state.state,
  }
  if (state.state === 'Enabled') {
    const elements: Record<string, unknown> = {}
    // Options the catalog does not describe stay as written.
    for (const [k, v] of Object.entries(was?.elements ?? {}))
      if (!entry.elements.some((el) => el.element === k)) elements[k] = v
    const problems: string[] = []
    for (const el of entry.elements) {
      const before = was?.elements?.[el.element]
      if (unchanged(el, state.raw[el.element], before)) {
        elements[el.element] = before
        continue
      }
      const r = elementValue(el, state.raw[el.element])
      if (r.ok) elements[el.element] = r.value
      else problems.push(r.message)
    }
    if (problems.length) return { ok: false, message: problems.join(' ') }
    if (Object.keys(elements).length) item.elements = elements
  }
  const side = setting.entry.id.split('.')[1]
  try {
    if (index !== undefined)
      return { ok: true, text: replaceItem(text, setting, index, item), at: toPointer([side, 'policies', index]) }
    const at = itemCount(text, setting)
    return { ok: true, text: addItem(text, setting, item), at: toPointer([side, 'policies', at]) }
  } catch (e) {
    return { ok: false, message: (e as Error).message }
  }
}
