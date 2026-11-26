// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// The Settings tab's rows for a draft (D34). GPOHammer's report rows are kept wherever the draft
// holds what the report was made from; only what is new or changed is laid out by the Studio, from
// the words GPOHammer publishes in its catalog (labels, value words, units, headings, left-out
// words), and marked Draft. GPOHammer's own report replaces them once it renders the file (R6).
import { parse } from 'yaml'
import { isFieldOf, type Catalog, type CatalogEntry, type CatalogSetting } from './catalog'
import { keysOf } from './edit'
import { optionOf, type KeyOption } from './key-options'
import type { ReportRow } from './report'
import {
  addressWords,
  certificateDetails,
  durationWords,
  icmpWords,
  permissionRows,
  trusteesOf,
  type ReportDefaults,
  type Trustees,
} from './report-formats'

/** What GPOHammer's report was made from: its rows and the definition's text then. */
export type ReportBase = { rows: ReportRow[]; text: string }

type Key = string | number
/** How the rows the Studio lays out are marked: Draft, and Unsaved where they differ from the file. */
type Mark = Pick<ReportRow, 'Draft' | 'Unsaved'>
type Data = unknown

/** GPOHammer's words for one entry, as its catalog carries them. */
type Words = {
  label?: string
  true?: string
  false?: string
  values?: Record<string, string>
  leftOut?: string
  unit?: string
  join?: string
  format?: string
  /** The kind of permission table an SDDL reads as: service, registry or file. */
  permissions?: string
  heading?: Heading
}
type HeadingLine = { kind?: string; name?: string; order?: boolean | 'prefix' }
type Heading = HeadingLine & { by?: string; variants?: Record<string, HeadingLine> }

const words = (e?: CatalogEntry) => ((e as { report?: Words } | undefined)?.report ?? {}) as Words

/** GPOHammer's words for true and false when an entry has no pair of its own. */
const BOOLEAN = { true: 'Enabled', false: 'Disabled' }

export const toPointer = (keys: Key[]) =>
  keys.map((k) => '/' + String(k).replace(/~/g, '~0').replace(/\//g, '~1')).join('')
const fromPointer = (p: string) =>
  p
    .split('/')
    .slice(1)
    .map((k) => k.replace(/~1/g, '/').replace(/~0/g, '~'))

function at(data: Data, keys: Key[]): Data {
  let v = data
  for (const k of keys) v = v && typeof v === 'object' ? (v as Record<string, unknown>)[k] : undefined
  return v
}

const same = (a: Data, b: Data) => JSON.stringify(a) === JSON.stringify(b)

/** Fills a heading or join template: `{field}`, `{a.b}`, `{field:leaf}`, `{display:category}`, `{key}`. */
function fill(template: string, item: Data, key?: string): string {
  return template.replace(/\{([^}:]+)(?::(\w+))?\}/g, (_, path: string, how?: string) => {
    const v = path === 'key' && key !== undefined ? key : at(item, path.split('.'))
    const s = v === undefined || v === null ? '' : String(v)
    if (how === 'leaf') return s.slice(s.lastIndexOf('\\') + 1)
    if (how === 'category') return s.split(' > ').slice(0, -1).join('/')
    if (how === 'policy') return s.split(' > ').at(-1) ?? ''
    return s
  })
}

/** What a value's words may also depend on: the catalog's report words, and the item holding it (a rule's protocol). */
export type DisplayContext = { report?: ReportDefaults; item?: Data }

/** A value in GPOHammer's words for its entry, in its report format where it has one (R18). */
export function display(e: CatalogEntry | undefined, v: Data, ctx: DisplayContext = {}): string {
  const w = words(e)
  if (v === undefined || v === null)
    return w.leftOut ?? (e?.whenLeftOut && 'means' in e.whenLeftOut ? e.whenLeftOut.means : '')
  if (w.format === 'duration' && typeof v === 'string') {
    const d = durationWords(v)
    if (d !== undefined) return d
  }
  if (Array.isArray(v) && ctx.report) {
    if (w.format === 'addresses') return addressWords(ctx.report, v, w.values)
    if (w.format === 'icmp') {
      const i = icmpWords(ctx.report, v, at(ctx.item, ['protocol']))
      if (i !== undefined) return i
    }
  }
  if (typeof v === 'boolean') return (v ? w.true : w.false) ?? BOOLEAN[String(v) as 'true' | 'false']
  if (Array.isArray(v)) return v.map((x) => (x && typeof x === 'object' ? object(w, x) : one(e, w, x))).join(', ')
  if (typeof v === 'object') return JSON.stringify(v)
  const s = one(e, w, v)
  return w.unit && typeof v === 'number' ? `${s} ${w.unit}` : s
}

/** An object in a list: through the join template, a custom ICMP row as GPOHammer writes one, or its pairs. */
function object(w: Words, x: Data): string {
  if (w.join) return fill(w.join, x)
  const o = x as Record<string, unknown>
  if (w.format === 'icmp') return `type ${String(o.type)}:code ${String(o.code)}`
  return Object.entries(o)
    .map(([k, v]) => `${k} ${typeof v === 'object' ? JSON.stringify(v) : String(v)}`)
    .join(' ')
}

function one(e: CatalogEntry | undefined, w: Words, v: Data): string {
  const s = String(v)
  return w.values?.[s] ?? e?.values?.find((x) => String(x.value) === s)?.label ?? s
}

/** GPMC's name for a map's key where the catalog's report words have one (a service's display name), any case. */
const keyName = (report: ReportDefaults, map: string, key: string) => optionOf(report, map, key)?.name ?? key

/**
 * A value under a key GPMC names, in GPMC's words for it, as GPOHammer's SettingsReportKeyDisplay: a
 * bitmask Enabled whatever its bits (each gets a row of its own), lines joined, a number's word, a
 * number with its unit, text in quotes.
 */
function keyWords(option: KeyOption, v: Data): string {
  if (option.bits) return 'Enabled'
  if (Array.isArray(v)) return v.map(String).join(', ')
  const word = option.values?.[String(v)]
  if (word !== undefined) return word
  if (option.unit) return `${String(v)} ${option.unit}`
  return typeof v === 'string' ? `"${v}"` : String(v)
}

/** True when a bitmask holds a bit GPMC names; a mask is read as a whole number, as GPOHammer reads it. */
const hasBit = (v: Data, bit: string) => (BigInt(Math.trunc(Number(v))) & BigInt(bit)) !== 0n

/** A left-out field that must be given, or given instead of another, has no default to show (GPOHammer's NoDefault). */
const NO_DEFAULT = /^(Required|Must be stated)/
const hasNoDefault = (e: CatalogEntry) =>
  !!e.whenLeftOut && ('required' in e.whenLeftOut || ('means' in e.whenLeftOut && NO_DEFAULT.test(e.whenLeftOut.means)))

/**
 * How an item of a list or map is headed: GPOHammer's template, else a map's item by its key (GPMC's
 * name for it where the catalog has one) and a list's by the list's label and order.
 */
function headingOf(
  list: CatalogEntry,
  byId: Map<string, CatalogEntry>,
  report: ReportDefaults,
  item: Data,
  n: number,
  mapKey?: string,
) {
  const key = mapKey === undefined ? undefined : keyName(report, list.id, mapKey)
  const spec = words(list).heading ?? words(byId.get(`${list.id}.*`)).heading
  if (!spec) return [key ?? `${list.label} (Order: ${n})`]
  let line: HeadingLine | undefined = spec
  if (spec.by && spec.variants) {
    const pick = spec.by
      .split('/')
      .map((f) => String(at(item, f.split('.')) ?? ''))
      .join('/')
    line = spec.variants[pick] ?? spec.variants[pick.split('/')[0]]
  }
  // A list's item whose template names a field it leaves empty (a registry item with no value name),
  // or that no variant fits, has no measured words: it is headed by the list's label, as GPOHammer does.
  const empty = (t?: string) =>
    [...(t ?? '').matchAll(/\{([A-Za-z0-9_.]+)(?::\w+)?\}/g)].some(([, f]) => fill(`{${f}}`, item) === '')
  if (mapKey === undefined && (!line || empty(line.kind) || empty(line.name))) return [`${list.label} (Order: ${n})`]
  line ??= {}
  const name = line.name !== undefined ? fill(line.name, item, key) : (key ?? list.label)
  const order = line.order ?? spec.order
  return [
    ...(line.kind ? [fill(line.kind, item, key)] : []),
    order === false ? name : order === 'prefix' ? `${n}. ${name}` : `${name} (Order: ${n})`,
  ]
}

/** What laying out an item draws on besides the item: the catalog, the definition's trustees, its certificates. */
type LayOut = {
  definition: string
  catalog: Catalog
  byId: Map<string, CatalogEntry>
  mark: Mark
  trustees: Trustees
  /** Each certificate file the definition names, by file name, as its bytes. */
  certificates: Record<string, Uint8Array>
}

/** The rows of one item a draft adds or changes, laid out from the catalog. */
function layOutItem(
  ctx: LayOut,
  s: CatalogSetting,
  keys: Key[],
  item: Data,
  n: number,
  key: string | undefined,
): ReportRow[] {
  const prefix = s.entry.id + (s.shape === 'list' ? '[*]' : '.*')
  const heading = headingOf(s.entry, ctx.byId, ctx.catalog.report, item, n, key)
  // An item that is one value, as an audit policy's setting: one row named by its key, in the words
  // of the key's own entry where the catalog has one.
  if (!item || typeof item !== 'object' || Array.isArray(item)) {
    const own = (key !== undefined && ctx.byId.get(`${s.entry.id}['${key}']`)) || ctx.byId.get(prefix) || s.entry
    const v = item
    return [
      {
        Definition: ctx.definition,
        Node: own.node,
        Gpmc: ctx.catalog.nodes.get(own.node)?.gpmc ?? '',
        Heading: [],
        Label: key ?? s.entry.label,
        Value: v ?? null,
        Display: display(own, v, { report: ctx.catalog.report }),
        IsDefault: v === undefined,
        Pointer: toPointer(keys),
        EntryId: own.id,
        ...ctx.mark,
      },
    ]
  }
  const known = ctx.catalog.report.keys?.[`${s.entry.id}.*`]
  const option = key !== undefined && known?.field ? optionOf(ctx.catalog.report, s.entry.id, key) : undefined
  return layOutFields(ctx, s, prefix, keys, item, heading, option && { field: known!.field!, option })
}

/**
 * The rows of an item's fields under `prefix`, and of each item of a list nested in it (a task's
 * triggers). `known` is GPMC's words for the item's key and the field they read (a security option's data).
 */
function layOutFields(
  ctx: LayOut,
  s: CatalogSetting,
  prefix: string,
  keys: Key[],
  item: Data,
  heading: string[],
  known?: { field: string; option: KeyOption },
): ReportRow[] {
  const { byId, catalog } = ctx
  const report = catalog.report
  const row = (e: CatalogEntry | undefined, rel: Key[], v: Data, label?: string, value: Data = v): ReportRow => ({
    Definition: ctx.definition,
    Node: e?.node ?? s.entry.node,
    Gpmc: catalog.nodes.get(e?.node ?? s.entry.node)?.gpmc ?? '',
    Heading: heading,
    Label: label ?? words(e).label ?? e?.label ?? String(rel.at(-1) ?? ''),
    Value: value ?? null,
    Display: display(e, v, { report, item }),
    IsDefault: v === undefined,
    Pointer: toPointer([...keys, ...rel]),
    EntryId: e?.id ?? prefix,
    ...ctx.mark,
  })
  const rows: ReportRow[] = []
  for (const f of s.fields) {
    const rest = f.id.slice(prefix.length)
    if (!f.id.startsWith(prefix) || !rest.startsWith('.') || rest.includes('[*]') || rest.includes('.*')) continue
    const rel = rest.split('.').filter(Boolean)
    const v = at(item, rel)
    if (v === undefined && hasNoDefault(f)) continue
    // A list of items nested in the item, as a task's triggers: each under its own heading line, a
    // word among them a row of its own. A list joined on one row, or ICMP types GPMC lists, is not.
    const w = words(f)
    const nested =
      Array.isArray(v) &&
      !w.join &&
      v.some((x) => x && typeof x === 'object' && !Array.isArray(x)) &&
      s.fields.some((x) => x.id.startsWith(`${f.id}[*].`)) &&
      !(w.format === 'icmp' && icmpWords(report, v, at(item, ['protocol'])) !== undefined)
    if (nested) {
      v.forEach((x, i) => {
        if (x && typeof x === 'object' && !Array.isArray(x))
          rows.push(
            ...layOutFields(ctx, s, `${f.id}[*]`, [...keys, ...rel, i], x, [
              ...heading,
              ...headingOf(f, byId, report, x, i + 1),
            ]),
          )
        else rows.push({ ...row(f, [...rel, i], x), Display: String(x) })
      })
      continue
    }
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      // A map of plain values, as a policy's elements: a row for each, named by its key.
      if (f.type !== 'map') continue
      const each = byId.get(`${f.id}.*`)
      for (const [k, x] of Object.entries(v)) {
        // A key the catalog has a field for (a preference item's properties) has its own row already.
        if (byId.has(`${f.id}.${k}`)) continue
        // A policy's list that stores names: a row per entry, named by it, as GPOHammer reports it.
        if (x && typeof x === 'object' && !Array.isArray(x))
          for (const [n, d] of Object.entries(x)) rows.push(row(each, [...rel, k, n], d, n))
        else rows.push(row(each, [...rel, k], x, k))
      }
      continue
    }
    // Left out with no words for it, as a service's SDDL: GPOHammer shows no row.
    if (v === undefined && (f.type === 'object' || f.type === 'map' || !display(f, v))) continue
    // An SDDL as GPMC's permission tables, in place of its text (R18).
    if (w.format === 'permissions' && typeof v === 'string') {
      const table = permissionRows(report, ctx.trustees, w.permissions ?? '', v)
      if (table) {
        for (const t of table)
          rows.push({ ...row(f, rel, v, t.label), Heading: [...heading, ...t.heading], Display: t.display })
        continue
      }
    }
    // The field GPMC's words for the key read, and a bitmask's bits, each a row at the same value.
    if (known && v !== undefined && rel.join('.') === known.field) {
      rows.push({ ...row(f, rel, v), Display: keyWords(known.option, v) })
      for (const [bit, label] of Object.entries(known.option.bits ?? {}))
        rows.push({ ...row(f, rel, v, label), Display: hasBit(v, bit) ? report.true : report.false })
      continue
    }
    rows.push(row(f, rel, v))
    // A certificate file's details, after its name, where the clone holds the file (R18).
    if (w.format === 'certificate' && typeof v === 'string' && ctx.certificates[v])
      for (const d of certificateDetails(report, ctx.certificates[v]) ?? [])
        rows.push({ ...row(f, rel, v, d.label, d.value), Display: d.value })
  }
  return rows
}

/** The list or map setting a row sits in, and its item's key, from the row's entry and pointer. */
function unitOf(settings: CatalogSetting[], r: ReportRow) {
  const parts = fromPointer(r.Pointer)
  for (const s of settings) {
    const prefix = s.entry.id + (s.shape === 'list' ? '[*]' : '.*')
    if (!r.EntryId.startsWith(prefix)) continue
    const keys = keysOf(s.entry.id)!
    if (keys.some((k, i) => parts[i] !== k) || parts.length <= keys.length) continue
    return { s, keys, key: parts[keys.length] }
  }
  return undefined
}

/**
 * The rows the Settings tab shows for `text`: GPOHammer's rows from `base` where the draft still
 * holds what they were made from, renumbered as items move, and the Studio's for the rest.
 */
export function draftRows(
  catalog: Catalog,
  definition: string,
  base: ReportBase | undefined,
  text: string,
  mark: Mark = { Draft: true },
  /** Each certificate file the draft names, from `policy/certificates/`, by file name (R18). */
  certificates: Record<string, Uint8Array> = {},
) {
  const now: Data = parse(text)
  const before: Data = base ? parse(base.text) : undefined
  const rows = base?.rows ?? []
  const byId = new Map(catalog.entries.map((e) => [e.id, e]))
  const ctx: LayOut = { definition, catalog, byId, mark, trustees: trusteesOf(catalog.report, now), certificates }
  // What is laid out item by item: each list or map setting, but a list joined on one row (Security
  // Filtering); and each list of items in a setting of values, as a GPO's delegation.
  const joined = (e: CatalogEntry) => !!words(e).join
  const listsIn = (s: CatalogSetting): CatalogSetting[] =>
    s.shape !== 'value'
      ? []
      : s.fields
          .filter((f) => f.type === 'list' && !joined(f) && s.fields.some((x) => x.id.startsWith(`${f.id}[*].`)))
          .map((f) => ({
            entry: f,
            fields: s.fields.filter((x) => isFieldOf(x.id, `${f.id}[*]`)),
            shape: 'list',
            rules: [],
          }))
  const items = catalog.settings
    .flatMap((s) => (s.shape === 'value' ? listsIn(s) : joined(s.entry) ? [] : [s]))
    .filter((s) => keysOf(s.entry.id))
  const units = rows.map((r) => unitOf(items, r))
  const out: ReportRow[] = []
  const done = new Set<CatalogSetting>()
  const pointers = new Set<string>()

  /** A list or map setting's rows, item by item, as the draft holds them. */
  function emit(s: CatalogSetting, keys: string[]) {
    done.add(s)
    const was = at(before, keys)
    const is = at(now, keys)
    const mine = rows.filter((_, i) => units[i]?.s === s)
    const used = new Set<string>()
    const entries: [Key, Data][] = Array.isArray(is)
      ? is.map((v, i) => [i, v])
      : is && typeof is === 'object'
        ? Object.entries(is)
        : []
    entries.forEach(([key, item], i) => {
      const n = i + 1
      // The report's own rows for an item the draft holds unchanged, wherever it now sits.
      const old = Array.isArray(was)
        ? was.findIndex((v, j) => !used.has(String(j)) && same(v, item))
        : was && typeof was === 'object' && same((was as Record<string, unknown>)[key], item)
          ? key
          : -1
      if (old !== -1 && base) {
        used.add(String(old))
        const from = toPointer([...keys, old])
        const to = toPointer([...keys, key])
        for (const r of mine.filter((r) => r.Pointer === from || r.Pointer.startsWith(`${from}/`)))
          out.push({
            ...r,
            Pointer: to + r.Pointer.slice(from.length),
            Heading: r.Heading.map((h) => h.replace(/\(Order: \d+\)$/, `(Order: ${n})`).replace(/^\d+\. /, `${n}. `)),
          })
      } else {
        const laid = layOutItem(ctx, s, [...keys, key], item, n, typeof key === 'string' ? key : undefined)
        // An item edited where it stands: only the rows whose value changed are unsaved. A list that
        // grew or shrank has moved its items, so each laid-out item is new there.
        const prior = Array.isArray(was)
          ? Array.isArray(is) && is.length === was.length
            ? was[key as number]
            : undefined
          : was && typeof was === 'object'
            ? (was as Record<string, unknown>)[key]
            : undefined
        if (mark.Unsaved && prior !== undefined)
          for (const r of laid) {
            const rel = fromPointer(r.Pointer).slice(keys.length + 1)
            if (same(at(prior as Data, rel), at(item, rel))) delete r.Unsaved
          }
        out.push(...laid)
      }
    })
  }

  rows.forEach((r, i) => {
    const unit = units[i]
    if (unit) {
      if (!done.has(unit.s)) emit(unit.s, unit.keys)
      return
    }
    const keys = fromPointer(r.Pointer)
    const v = at(now, keys)
    pointers.add(r.Pointer)
    if (same(v, at(before, keys))) out.push(r)
    else {
      const e = byId.get(r.EntryId)
      const shown = display(e, v, { report: catalog.report })
      out.push({ ...r, Value: v ?? null, Display: shown, IsDefault: v === undefined, ...mark })
    }
  })

  // What the report has no row for: a list or map new to the GPO, or a value set for the first time,
  // in the catalog's order, as GPOHammer walks it (Security Filtering before Delegation).
  const index = new Map(catalog.entries.map((e, i) => [e.id, i]))
  const unitById = new Map(items.map((s) => [s.entry.id, s]))
  const slots: CatalogEntry[] = catalog.settings
    .flatMap((s) => (s.shape === 'value' ? (s.fields.length ? s.fields : [s.entry]) : [s.entry]))
    .sort((a, b) => (index.get(a.id) ?? 0) - (index.get(b.id) ?? 0))
  for (const e of slots) {
    const k = keysOf(e.id)
    if (!k || at(now, k) === undefined) continue
    const unit = unitById.get(e.id)
    if (unit) {
      if (!done.has(unit)) emit(unit, k)
      continue
    }
    if (e.type === 'object' || e.type === 'map') continue
    const v = at(now, k)
    const p = toPointer(k)
    // Shown already, as a row of its own or rows below it.
    if (pointers.has(p) || out.some((r) => r.Pointer.startsWith(`${p}/`))) continue
    out.push({
      Definition: definition,
      Node: e.node,
      Gpmc: catalog.nodes.get(e.node)?.gpmc ?? '',
      Heading: [],
      Label: words(e).label ?? e.label,
      Value: v,
      Display: display(e, v, { report: catalog.report }),
      IsDefault: false,
      Pointer: toPointer(k),
      EntryId: e.id,
      ...mark,
    })
  }
  // Areas in GPOHammer's order, the order its catalog lists their settings in (policies, then
  // security settings, then preferences); a stable sort keeps each area's rows as they are.
  const rank = new Map<string, number>()
  for (const e of catalog.entries) if (!rank.has(e.node)) rank.set(e.node, rank.size)
  // The GPO's own areas (Details, Scope, Delegation) come first, as GPOHammer reports them.
  const of = (r: ReportRow) => (r.Node.startsWith('gpo.') ? -1 : (rank.get(r.Node) ?? rank.size))
  return out.sort((a, b) => of(a) - of(b))
}
