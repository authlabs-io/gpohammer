// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// Edits to a GPO definition's YAML, made in place through the yaml library's Document so comments,
// key order and quoting elsewhere in the file stay as written (D33). Each returns the new text; the
// caller checks it against GPOHammer's schema before it is kept.
import { isMap, isScalar, isSeq, parseDocument, type Document } from 'yaml'
import type { CatalogEntry, CatalogSetting } from './catalog'

/**
 * As GPOHammer writes its files: no folding, sequences level with their key, escapes kept on one
 * line, and a string that needs quotes in single quotes (`'1'`, not `"1"`).
 */
export const WRITE = {
  lineWidth: 0,
  indentSeq: false,
  doubleQuotedMinMultiLineLength: Infinity,
  singleQuote: true,
} as const

/** The keys of a catalog id with no wildcard: `$.computer.firewall.inboundRules` → computer, firewall, inboundRules. */
export function keysOf(id: string): string[] | undefined {
  if (id.includes('[*]') || id.includes('.*')) return undefined
  // Keys are dotted, or quoted where a name holds a dot or space: auditPolicies['Audit Logon'].
  return [...id.replace(/^\$/, '').matchAll(/\.([^.[]+)|\['([^']*)'\]/g)].map((m) => m[1] ?? m[2])
}

/** A field's place inside one item: `$.x.rules[*].secure.require` under `$.x.rules[*]` → secure, require. */
export const relKeys = (field: CatalogEntry, under: string) => field.id.slice(under.length).split('.').filter(Boolean)

/** Where a setting's items sit: the list's `[*]` or the map's `.*`. */
export const itemPrefix = (s: CatalogSetting) =>
  s.entry.id + (s.shape === 'list' ? '[*]' : s.shape === 'map' ? '.*' : '')

/**
 * The fields a form can offer for one item (or for a value setting itself): plain values, and lists
 * of plain values. Objects are headings; lists of objects and maps are left to the Definition tab.
 */
export function formFields(s: CatalogSetting): { editable: CatalogEntry[]; left: CatalogEntry[] } {
  const under = itemPrefix(s)
  const below = s.fields.filter((f) => f.id.startsWith(under) && f.id !== under)
  const complex = (f: CatalogEntry) =>
    below.some((g) => g !== f && (g.id.startsWith(`${f.id}[*]`) || g.id.startsWith(`${f.id}.*`)))
  const editable: CatalogEntry[] = []
  const left: CatalogEntry[] = []
  for (const f of below) {
    const rest = f.id.slice(under.length)
    if (rest.includes('[*]') || rest.includes('.*')) continue // inside a list of objects or a map: its parent is "left"
    if (complex(f)) left.push(f)
    else if (f.type === 'object' || f.type === 'map' || f.type === 'any') continue
    else editable.push(f)
  }
  if (s.shape === 'value' && below.length === 0) editable.push(s.entry)
  return { editable, left }
}

/** The fields one level inside `prefix`: an item's `[*].name` under `…rules[*]`, not `[*].secure.require`. */
export const childrenOf = (fields: CatalogEntry[], prefix: string) =>
  fields.filter((e) => e.id.startsWith(`${prefix}.`) && /^[^.[*]+$/.test(e.id.slice(prefix.length + 1)))

/**
 * The control a field needs: a list of accounts (`{ sid, name }` each), one account, a list of
 * objects (an item card each), an object's fields, a plain value or list of them, or YAML for what
 * the catalog does not spell out (a map of free keys, a value that may be one of several shapes).
 */
export type FieldKind = 'accounts' | 'account' | 'words' | 'objects' | 'object' | 'plain' | 'yaml'

const isAccount = (kids: CatalogEntry[]) =>
  kids.length === 2 && kids.every((k) => k.id.endsWith('.sid') || k.id.endsWith('.name'))

export function kindOf(fields: CatalogEntry[], f: CatalogEntry): FieldKind {
  const under = (p: string) => fields.some((e) => e.id === p || e.id.startsWith(`${p}.`) || e.id.startsWith(`${p}[`))
  if (under(`${f.id}.*`) || f.type === 'any' || f.type === 'map') return 'yaml'
  const types = f.type.split('|')
  if (under(`${f.id}[*]`)) {
    if (under(`${f.id}[*].*`)) return 'yaml'
    const kids = childrenOf(fields, `${f.id}[*]`)
    if (kids.length === 0) return 'plain'
    if (isAccount(kids)) return 'accounts'
    // Named words, or a row of a few plain fields: ICMP types by name, or a custom type and code.
    if (f.values?.length && kids.every((k) => kindOf(fields, k) === 'plain')) return 'words'
    return 'objects'
  }
  if (types.includes('object')) {
    const kids = childrenOf(fields, f.id)
    // A value that is an object or something else (a principal or a word) has no one form.
    if (types.length > 1 || kids.length === 0) return 'yaml'
    return isAccount(kids) ? 'account' : 'object'
  }
  return 'plain'
}

/**
 * What only plan checks about a field, against Active Directory (the catalog's `checkedAtPlan`,
 * GPOHammer decision 339): validate leaves it, so the form says so. An account picker or a YAML box
 * holds the fields below it too, so their checks are its own.
 */
export function planChecks(fields: CatalogEntry[], f: CatalogEntry): string[] {
  const kind = kindOf(fields, f)
  const own =
    kind === 'account' || kind === 'accounts' || kind === 'yaml'
      ? fields.filter((e) => e.id === f.id || e.id.startsWith(`${f.id}.`) || e.id.startsWith(`${f.id}[`))
      : [f]
  return [...new Set(own.flatMap((e) => (e.checkedAtPlan ? [e.checkedAtPlan] : [])))]
}

/** An object or list with nothing in it, as left out. */
export const emptied = (v: unknown): unknown =>
  v === undefined ||
  v === null ||
  (Array.isArray(v) && v.length === 0) ||
  (typeof v === 'object' && !Array.isArray(v) && Object.keys(v as object).length === 0)
    ? undefined
    : v

/**
 * Builds a nested object from values keyed by their keys inside the item, over a copy of `base` when
 * duplicating one; an undefined value leaves its key out.
 */
export function buildItem(values: [string[], unknown][], base?: unknown): Record<string, unknown> {
  const item: Record<string, unknown> =
    base && typeof base === 'object' ? (structuredClone(base) as Record<string, unknown>) : {}
  for (const [keys, value] of values) {
    let at: Record<string, unknown> | undefined = item
    for (const k of keys.slice(0, -1)) {
      if (!at[k] || typeof at[k] !== 'object') {
        // Nothing to leave out where the parent object is not there; never the same key a level up.
        if (value === undefined) {
          at = undefined
          break
        }
        at[k] = {}
      }
      at = at[k] as Record<string, unknown>
    }
    if (!at) continue
    if (value === undefined) delete at[keys.at(-1)!]
    else at[keys.at(-1)!] = value
  }
  // An object emptied by leaving its fields out is left out too, as a rule's secure settings.
  for (const [keys] of values)
    for (let n = keys.length - 1; n > 0; n--) {
      let at: unknown = item
      for (const k of keys.slice(0, n - 1)) at = (at as Record<string, unknown> | undefined)?.[k]
      const parent = at as Record<string, unknown> | undefined
      const child = parent?.[keys[n - 1]]
      if (child && typeof child === 'object' && !Array.isArray(child) && Object.keys(child).length === 0)
        delete parent![keys[n - 1]]
    }
  return item
}

/** A value inside an item by its keys. */
export function pick(item: unknown, keys: string[]): unknown {
  let at = item
  for (const k of keys) at = at && typeof at === 'object' ? (at as Record<string, unknown>)[k] : undefined
  return at
}

/**
 * One item of a list or map setting, as a report row points at it: a list's index
 * (`/computer/firewall/inboundRules/0/name`) or a map's name (`/computer/securityTemplate/services/Spooler/startMode`).
 */
export type ItemRef = { setting: CatalogSetting; key: number | string; pointer: string }

const unescape = (p: string) => p.replace(/~1/g, '/').replace(/~0/g, '~')
const escape = (k: string | number) => String(k).replace(/~/g, '~0').replace(/\//g, '~1')

/** The list or map setting and item a report row sits in, from its catalog entry and JSON pointer. */
export function itemOf(settings: CatalogSetting[], entryId: string, pointer: string): ItemRef | undefined {
  const parts = pointer.split('/').slice(1).map(unescape)
  for (const setting of settings) {
    if (setting.shape === 'value') continue
    const keys = keysOf(setting.entry.id)
    if (!keys || !entryId.startsWith(itemPrefix(setting))) continue
    const key = parts[keys.length]
    if (keys.some((k, i) => parts[i] !== k) || key === undefined) continue
    if (setting.shape === 'list' && !/^\d+$/.test(key)) continue
    return {
      setting,
      key: setting.shape === 'list' ? Number(key) : key,
      pointer: '/' + [...keys, key].map(escape).join('/'),
    }
  }
  return undefined
}

/** The value setting a report row shows, or one of its fields: `auditPolicies['Audit Logon']`. */
export function valueSettingOf(settings: CatalogSetting[], entryId: string): CatalogSetting | undefined {
  let best: CatalogSetting | undefined
  for (const s of settings) {
    if (s.shape !== 'value' || !keysOf(s.entry.id)) continue
    const id = s.entry.id
    const hit = entryId === id || entryId.startsWith(`${id}.`) || entryId.startsWith(`${id}[`)
    if (hit && (!best || id.length > best.entry.id.length)) best = s
  }
  return best
}

/** The item at `key` of a list or map setting in this text, as plain data. */
export function itemAt(text: string, s: CatalogSetting, key: number | string): unknown {
  const keys = keysOf(s.entry.id)
  if (!keys) return undefined
  try {
    const v = parse(text).getIn([...keys, key], true)
    if (isScalar(v)) return v.value
    return v && typeof v === 'object' && 'toJSON' in v ? (v as { toJSON(): unknown }).toJSON() : undefined
  } catch {
    return undefined
  }
}

const parse = (text: string) => {
  const doc = parseDocument(text)
  if (doc.errors.length) throw new Error(`The definition is not valid YAML: ${doc.errors[0].message}`)
  return doc
}

/** How many items a list or map setting holds in this text; 0 when it is left out. */
export function itemCount(text: string, s: CatalogSetting): number {
  const keys = keysOf(s.entry.id)
  if (!keys) return 0
  try {
    const node = parse(text).getIn(keys, true)
    return isSeq(node) || isMap(node) ? node.items.length : 0
  } catch {
    return 0
  }
}

/** True when the text declares the setting (any value at its keys). */
export function isDeclared(text: string, s: CatalogSetting): boolean {
  const keys = keysOf(s.entry.id)
  if (!keys) return false
  try {
    return parse(text).hasIn(keys)
  } catch {
    return false
  }
}

/** The names a map setting already uses, so a new item cannot take one. */
export function mapKeys(text: string, s: CatalogSetting): string[] {
  const keys = keysOf(s.entry.id)
  if (!keys) return []
  try {
    const node = parse(text).getIn(keys, true)
    return isMap(node) ? node.items.map((p) => String(isScalar(p.key) ? p.key.value : p.key)) : []
  } catch {
    return []
  }
}

/** Adds one item to a list setting (after `after` when given, as a duplicate beside its original), or one named item to a map setting, creating the setting if it is left out. */
export function addItem(text: string, s: CatalogSetting, item: unknown, name?: string, after?: number): string {
  const keys = keysOf(s.entry.id)
  if (!keys) throw new Error(`${s.entry.label} cannot be added to here.`)
  const doc = parse(text)
  const node = doc.getIn(keys, true)
  if (s.shape === 'list') {
    if (isSeq(node)) {
      if (after !== undefined && after < node.items.length - 1) node.items.splice(after + 1, 0, doc.createNode(item))
      else node.add(doc.createNode(item))
    } else doc.setIn(keys, doc.createNode([item]))
  } else {
    if (!name) throw new Error('A name is needed.')
    if (isMap(node)) {
      if (node.has(name)) throw new Error(`${s.entry.label} already has ${name}.`)
      node.set(doc.createNode(name), doc.createNode(item))
    } else doc.setIn(keys, doc.createNode({ [name]: item }))
  }
  return doc.toString(WRITE)
}

const isPlain = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v)

/**
 * `node` changed to hold `value`, keeping the nodes (and their comments and quoting) of what is
 * unchanged: a rule edited keeps the lines the admin did not touch as written.
 */
function merge(doc: Document, node: unknown, value: unknown): unknown {
  if (isMap(node) && isPlain(value)) {
    for (const pair of [...node.items]) {
      const k = isScalar(pair.key) ? String(pair.key.value) : String(pair.key)
      if (!(k in value)) node.delete(pair.key)
    }
    for (const [k, v] of Object.entries(value)) {
      const now = node.get(k, true)
      if (now === undefined) node.set(doc.createNode(k), doc.createNode(v))
      else {
        const next = merge(doc, now, v)
        if (next !== now) node.set(k, next)
      }
    }
    return node
  }
  if (isScalar(node) && node.value === value) return node
  if (isSeq(node) && JSON.stringify(node.toJSON()) === JSON.stringify(value)) return node
  return doc.createNode(value)
}

/**
 * Changes one item of a list or map setting in place. A map item given a new `name` is renamed where
 * it stands, never over another item.
 */
export function replaceItem(
  text: string,
  s: CatalogSetting,
  key: number | string,
  item: unknown,
  name?: string,
): string {
  const keys = keysOf(s.entry.id)
  if (!keys) throw new Error(`${s.entry.label} cannot be changed here.`)
  const doc = parse(text)
  const node = doc.getIn(keys, true)
  if (s.shape === 'list') {
    if (!isSeq(node) || typeof key !== 'number' || !node.items[key])
      throw new Error(`${s.entry.label} has no item ${Number(key) + 1}.`)
    node.items[key] = merge(doc, node.items[key], item) as (typeof node.items)[number]
  } else {
    const pair = isMap(node)
      ? node.items.find((p) => String(isScalar(p.key) ? p.key.value : p.key) === String(key))
      : undefined
    if (!pair) throw new Error(`${s.entry.label} has no ${key}.`)
    if (name !== undefined && name !== String(key)) {
      if ((node as { has(k: string): boolean }).has(name)) throw new Error(`${s.entry.label} already has ${name}.`)
      pair.key = doc.createNode(name)
    }
    pair.value = merge(doc, pair.value, item) as typeof pair.value
  }
  return doc.toString(WRITE)
}

/** Removes one item of a list or map setting; the setting goes too when it is left empty. */
export function removeItem(text: string, s: CatalogSetting, key: number | string): string {
  const keys = keysOf(s.entry.id)
  if (!keys) throw new Error(`${s.entry.label} cannot be changed here.`)
  const doc = parse(text)
  const node = doc.getIn(keys, true)
  if (isSeq(node) && typeof key === 'number' && node.items[key]) node.items.splice(key, 1)
  else if (isMap(node) && node.has(key)) node.delete(key)
  else throw new Error(`${s.entry.label} has no ${typeof key === 'number' ? `item ${key + 1}` : key}.`)
  // A setting the schema requires stays, empty: Security Filtering with no one in it applies to nobody.
  const required = !!s.entry.whenLeftOut && 'required' in s.entry.whenLeftOut
  if (node.items.length === 0 && !required) {
    doc.deleteIn(keys)
    prune(doc, keys)
  }
  return doc.toString(WRITE)
}

/** The value at a value setting's field, or undefined when it is left out. */
export function valueAt(text: string, id: string): unknown {
  const keys = keysOf(id)
  if (!keys) return undefined
  try {
    const v = parse(text).getIn(keys)
    return v && typeof v === 'object' && 'toJSON' in v ? (v as { toJSON(): unknown }).toJSON() : v
  } catch {
    return undefined
  }
}

/** Removes keys left as empty maps after a delete, up to the document's root. */
function prune(doc: Document, keys: string[]) {
  for (let n = keys.length - 1; n > 0; n--) {
    const parent = doc.getIn(keys.slice(0, n), true)
    if (isMap(parent) && parent.items.length === 0) doc.deleteIn(keys.slice(0, n))
    else break
  }
}

/**
 * Sets one of a GPO's top-level words, `comment` or `wmiFilter`, or leaves it out when `value` is
 * undefined. A new key goes before `permissions`, where GPOHammer writes it, not at the file's end.
 */
export function setGpoField(text: string, key: 'comment' | 'wmiFilter', value: string | undefined): string {
  const doc = parseDocument(text)
  const root = doc.contents
  if (!isMap(root)) return text
  if (value === undefined) doc.delete(key)
  else if (root.has(key)) doc.set(key, value)
  else {
    doc.set(key, value)
    // `set` adds the key last; move it to just before `permissions`.
    const at = root.items.findIndex((p) => isScalar(p.key) && p.key.value === 'permissions')
    if (at >= 0) root.items.splice(at, 0, root.items.pop()!)
  }
  return doc.toString(WRITE)
}

/** Sets each field of a value setting, or leaves it out when its value is undefined. */
export function setValues(text: string, values: [string, unknown][]): string {
  const doc = parse(text)
  for (const [id, value] of values) {
    const keys = keysOf(id)
    if (!keys) continue
    if (value === undefined) {
      if (doc.hasIn(keys)) {
        doc.deleteIn(keys)
        prune(doc, keys)
      }
    } else {
      // An unchanged value keeps its node, so its quoting and comments stay as written.
      const now = doc.getIn(keys, true)
      if (now === undefined) doc.setIn(keys, doc.createNode(value))
      else if (merge(doc, now, value) !== now) doc.setIn(keys, merge(doc, now, value))
    }
  }
  return doc.toString(WRITE)
}
