// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// GPOHammer's settings catalog: GPMC's tree of nodes and every setting a GPO definition can hold,
// with GPOHammer's own words for each (D31). It is 2 MB, so it is loaded only when first needed.
import type { DeclarationRule } from './declaration-rules'
import type { ReportDefaults } from './report-formats'

/**
 * A place in GPMC's tree. GPOHammer publishes no schema for the catalog, so these types follow
 * src/catalog/settings-catalog.json and name only the fields the Studio reads.
 */
export type CatalogNode = {
  id: string
  parent: string | null
  label: string
  gpmc: string
  /** GPOHammer's help for the area, shown above its settings. */
  note?: string
}

export type CatalogValue = { value: unknown; label: string; meaning?: string }

/** One setting: a path into a GPO definition, as `$.computer.policies[*].state`. */
export type CatalogEntry = {
  kind: string
  id: string
  definition?: string
  type: string
  node: string
  label: string
  description: string
  values?: CatalogValue[]
  /** Required, or what leaving the setting out means. */
  whenLeftOut?: { required: true } | { means: string }
  keywords?: string[]
  /** Takes text of its own as well as the values named. */
  freeText?: boolean
  /** A regular expression the value must match. A list of words carries them as `values` too (R14). */
  pattern?: string
  /** What a number counts, as "protocol number". */
  unit?: string
  /** What only plan checks, against Active Directory; validate leaves it (GPOHammer decision 339). */
  checkedAtPlan?: string
  /** A GPMC check box: ticked writes true, unticked leaves the field out (GPOHammer decision 567). */
  checkbox?: boolean
}

/**
 * How a setting holds its values: a list of items (inbound rules), a map of items by name (system
 * services by service name), or values set in place (an audit policy, the firewall's profiles).
 */
export type Shape = 'list' | 'map' | 'value'

/**
 * A setting as an admin thinks of one: a catalog entry with no parent entry in its node, and the
 * entries below it there as its fields. Inbound Rules is one setting; each rule's name, protocol and
 * ports are its fields.
 */
export type CatalogSetting = {
  entry: CatalogEntry
  /** The entries below it in its node, in the catalog's order. */
  fields: CatalogEntry[]
  shape: Shape
  /** The declaration rules at the setting or below it: which of its fields go together (R14). */
  rules: DeclarationRule[]
}

/** The areas the settings search shows: a GPO's two sides and its details, scope and delegation. */
export const SEARCH_ROOTS = ['computer', 'user', 'gpo'] as const

export type Catalog = {
  version: string
  nodes: Map<string, CatalogNode>
  /** Each node's children, in the catalog's order; roots under `''`. */
  children: Map<string, CatalogNode[]>
  /** GPO entries only, in the catalog's order. */
  entries: CatalogEntry[]
  /** The settings those entries make, in the tree's order. */
  settings: CatalogSetting[]
  /** Each entry's search text, lower case, by entry id. */
  text: Map<string, string>
  /** The settings report's own words: true and false, ICMP types, address sets, accounts, permissions, certificates, SDDL (R18). */
  report: ReportDefaults
  /** Every declaration rule the catalog publishes (R14). */
  rules: DeclarationRule[]
}

/** The id one step up: `$.a.b[*].c` → `$.a.b[*]` → `$.a.b` → `$.a`. */
export function up(id: string): string | undefined {
  const m = /^(.*?)(\[\*\]|\.\*|\.[^.[]+)$/.exec(id)
  return m && m[1] !== '$' ? m[1] : undefined
}

/** True when `id` is `parent` or sits below it as a field, item or map entry. */
export const isFieldOf = (id: string, parent: string) =>
  id === parent || id.startsWith(`${parent}.`) || id.startsWith(`${parent}[`)

/**
 * Groups entries into settings: each entry with no parent entry in its own node, its fields, and
 * the rules at it or below it.
 */
export function settingsOf(entries: CatalogEntry[], rules: DeclarationRule[] = []): CatalogSetting[] {
  const byId = new Map(entries.map((e) => [e.id, e]))
  const parentIn = (e: CatalogEntry) => {
    for (let p = up(e.id); p; p = up(p)) if (byId.get(p)?.node === e.node) return true
    return false
  }
  const settings: CatalogSetting[] = []
  for (const entry of entries) {
    if (parentIn(entry)) continue
    const fields = entries.filter((e) => e !== entry && e.node === entry.node && isFieldOf(e.id, entry.id))
    // A container whose fields all sit in other areas, as Computer Configuration's own entry: no setting.
    if (
      fields.length === 0 &&
      entries.some((e) => e.node !== entry.node && e.id !== entry.id && isFieldOf(e.id, entry.id))
    )
      continue
    const shape: Shape = fields.some((f) => f.id.startsWith(`${entry.id}[*]`))
      ? 'list'
      : fields.some((f) => f.id.startsWith(`${entry.id}.*`))
        ? 'map'
        : 'value'
    const own = rules.filter((r) => r.at.some((at) => isFieldOf(at, entry.id)))
    settings.push({ entry, fields, shape, rules: own })
  }
  return settings
}

type RawCatalog = {
  catalogVersion: string
  nodes: CatalogNode[]
  entries: CatalogEntry[]
  report?: ReportDefaults
  rules?: DeclarationRule[]
}

export function buildCatalog(raw: RawCatalog): Catalog {
  const roots = new Set<string>(SEARCH_ROOTS)
  const nodes = new Map(raw.nodes.map((n) => [n.id, n]))
  const rootOf = (id: string): string => {
    let n = nodes.get(id)
    while (n?.parent) n = nodes.get(n.parent)
    return n?.id ?? ''
  }
  const kept = raw.nodes.filter((n) => roots.has(rootOf(n.id)))
  const children = new Map<string, CatalogNode[]>()
  for (const n of kept) {
    const key = n.parent ?? ''
    children.set(key, [...(children.get(key) ?? []), n])
  }
  // In the tree's order: Computer Configuration, User Configuration, then the GPO's own fields.
  const order = (e: CatalogEntry) => SEARCH_ROOTS.indexOf(rootOf(e.node) as (typeof SEARCH_ROOTS)[number])
  const entries = raw.entries
    .filter((e) => e.kind === 'gpo' && roots.has(rootOf(e.node)))
    .sort((a, b) => order(a) - order(b))
  const text = new Map(
    entries.map((e) => [
      e.id,
      [
        e.label,
        nodes.get(e.node)?.gpmc,
        e.description,
        ...(e.keywords ?? []),
        ...(e.values ?? []).map((v) => `${v.label} ${String(v.value)}`),
        e.id,
      ]
        .join('\n')
        .toLowerCase(),
    ]),
  )
  return {
    version: raw.catalogVersion,
    nodes: new Map(kept.map((n) => [n.id, n])),
    children,
    entries,
    settings: settingsOf(entries, raw.rules ?? []),
    text,
    report: raw.report ?? { true: 'Enabled', false: 'Disabled', bareUnits: [] },
    rules: raw.rules ?? [],
  }
}

let loading: Promise<Catalog> | undefined

/** The catalog, fetched as its own chunk the first time it is asked for. */
export function loadCatalog(): Promise<Catalog> {
  loading ??= import('../../../src/catalog/settings-catalog.json').then((m) =>
    buildCatalog(m.default as unknown as RawCatalog),
  )
  return loading
}

/** What only plan checks about an entry, in the catalog's words (GPOHammer decision 339). */
export const planCheckOf = (catalog: Catalog, id: string): string | undefined =>
  catalog.entries.find((e) => e.id === id)?.checkedAtPlan

/** True when `id` is `under` or sits below it. */
export const isUnder = (id: string, under: string) => id === under || id.startsWith(`${under}.`)

export type Found = {
  setting: CatalogSetting
  /** The fields a search matched, when it did not match the setting itself. */
  matched: CatalogEntry[]
}

/**
 * Settings matching every word of the query, in the setting's own words (label, GPMC path,
 * description, keywords, values) or any of its fields', below `under` when given. Settings whose
 * label holds every word come first, then the tree's order.
 */
export function searchCatalog(catalog: Catalog, query: string, under?: string): Found[] {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean)
  const has = (e: CatalogEntry) => words.every((w) => catalog.text.get(e.id)!.includes(w))
  const found: Found[] = []
  for (const setting of catalog.settings) {
    if (under && !isUnder(setting.entry.node, under)) continue
    if (words.length === 0 || has(setting.entry)) found.push({ setting, matched: [] })
    else {
      const matched = setting.fields.filter(has)
      // Every word in the setting and its fields together, as "inbound rule remote port".
      const all = [setting.entry, ...setting.fields].map((e) => catalog.text.get(e.id)!).join('\n')
      if (matched.length || words.every((w) => all.includes(w))) found.push({ setting, matched })
    }
  }
  if (words.length === 0) return found
  const inLabel = (f: Found) => words.every((w) => f.setting.entry.label.toLowerCase().includes(w))
  return [...found.filter(inLabel), ...found.filter((f) => !inLabel(f))]
}

/** How many of `found` sit at or below each node, for the tree's counts. */
export function countByNode(catalog: Catalog, found: Found[]): Map<string, number> {
  const counts = new Map<string, number>()
  for (const { setting } of found) {
    for (let n = catalog.nodes.get(setting.entry.node); n; n = n.parent ? catalog.nodes.get(n.parent) : undefined)
      counts.set(n.id, (counts.get(n.id) ?? 0) + 1)
  }
  return counts
}
