// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// A preference item's targeting as GPMC's Targeting Editor shows it (decision 487): one row per
// condition, in order, each with its join and NOT, collections holding rows of their own. Read from
// and written to the item's `preferenceTargets:` and `targets:` (decision 486), with the grammar of
// GPOHammer's ConvertFrom-PreferenceTarget (decisions 134, 138, 144) and the names
// ConvertTo-PreferenceTarget derives (decision 136). The expression is parsed here, never run.
import type { CatalogEntry } from './catalog'
import { checkHeld, ruledOut, valuesIn, type DeclarationRule } from './declaration-rules'
import { childrenOf, kindOf } from './edit'

export type Join = 'and' | 'or'

/** One condition: its kind's key and the value under it, and its name once it has one. */
export type Target = { name?: string; kind: string; field: unknown }

/**
 * A row: a condition or a collection (parentheses) of rows. `join` joins it to the row above; the
 * first row of a list has none, and is read and written AND (decision 144).
 */
export type Row = { id: number; join: Join; not: boolean; target?: Target; items?: Row[] }

/** What an item holds of its targeting. */
export type Targeting = { preferenceTargets?: unknown; targets?: unknown }

/** What the editor writes: the item's named conditions and its expression; no rows is `{}` and `''`. */
export type TargetingWrite = { preferenceTargets: Record<string, unknown>; targets: string }

export type ReadResult = { ok: true; rows: Row[] } | { ok: false; message: string }
export type PrintResult = ({ ok: true } & TargetingWrite) | { ok: false; message: string }

let made = 0
/** A row's identity in the editor, kept when it moves or changes. */
export const newRowId = () => ++made

const NAME = /^[A-Za-z_][A-Za-z0-9_]*$/
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v)

// ---- Reading (ConvertFrom-PreferenceTarget) ----

type ParseState = { tokens: string[]; at: number; named: Map<string, Target>; refuse: (text: string) => never }

// One level read left to right as PowerShell reads it (decision 600): an -and after an -or wraps what
// came before into a collection row, which is then the first row of the next run. Rows keep their joins
// (GPMC's rows); the module's inferred groups are the flat AND runs between OR rows.
function parseList(s: ParseState): Row[] {
  let items: Row[] = [parseTerm(s)]
  while (s.at < s.tokens.length && (s.tokens[s.at] === '-and' || s.tokens[s.at] === '-or')) {
    const join: Join = s.tokens[s.at++] === '-or' ? 'or' : 'and'
    const term = parseTerm(s)
    if (join === 'and' && items.some((r) => r.join === 'or'))
      items = [{ id: newRowId(), join: 'and', not: false, items }]
    items.push({ ...term, join })
  }
  return items
}

function parseTerm(s: ParseState): Row {
  const next = () => (s.at < s.tokens.length ? s.tokens[s.at] : undefined)
  let not = false
  if (next() === '-not') {
    s.at++
    not = true
    if (next() === '-not') s.refuse('with -not twice in a row; GPMC holds one NOT per target')
  }
  const token = next()
  if (token === undefined) s.refuse('ending where a target name or ( belongs')
  if (token === '(') {
    s.at++
    const items = parseList(s)
    if (next() !== ')') s.refuse('with a ( that is never closed')
    s.at++
    return { id: newRowId(), join: 'and', not, items }
  }
  if (NAME.test(token)) {
    s.at++
    const target = s.named.get(token.toLowerCase())
    if (!target) s.refuse(`naming '${token}', which ${PART} does not declare`)
    return { id: newRowId(), join: 'and', not, target: { ...target } }
  }
  return s.refuse(`with '${token}' where a target name or ( belongs`)
}

// Replaced by the item's own preferenceTargets path when a refusal names it.
const PART = '\u0000part'

/**
 * An item's targets as rows, or the refusal GPOHammer gives in its words: `where` names the item
 * (`user.preferences.driveMaps[1]`), and a name not declared names its `preferenceTargets`.
 */
export function readTargeting(item: Targeting, where = 'The item'): ReadResult {
  const part = `${where}.preferenceTargets`
  const refusal = (text: string): ReadResult => ({ ok: false, message: `${where} ${text}`.replace(PART, part) })
  const expression = item.targets ?? ''
  if (typeof expression !== 'string') return refusal("has targets that are not text; no targets is written targets: ''")
  const named = new Map<string, Target>()
  const declared = item.preferenceTargets ?? {}
  if (!isObj(declared)) return { ok: false, message: `${part} is not a map of named targets.` }
  for (const [name, value] of Object.entries(declared)) {
    const kinds = isObj(value) ? Object.keys(value) : []
    if (kinds.length !== 1) return { ok: false, message: `${part}.${name} does not hold exactly one kind of target.` }
    named.set(name.toLowerCase(), { name, kind: kinds[0], field: (value as Record<string, unknown>)[kinds[0]] })
  }
  if (expression.length === 0) return { ok: true, rows: [] }
  const tokens = [...expression.matchAll(/[()]|[^\s()]+/g)].map((m) => m[0])
  for (const [i, t] of tokens.entries()) {
    if (!t.startsWith('-')) continue
    if (!['-and', '-or', '-not'].includes(t.toLowerCase()))
      return refusal(`has targets '${expression}' with operator '${t}'; only -and, -or and -not are`)
    tokens[i] = t.toLowerCase()
  }
  if (tokens.length === 0) return refusal("has blank targets; no targets is written targets: ''")
  class Refused {
    text: string
    constructor(text: string) {
      this.text = text
    }
  }
  const s: ParseState = {
    tokens,
    at: 0,
    named,
    refuse: (text) => {
      throw new Refused(text)
    },
  }
  try {
    const rows = parseList(s)
    if (s.at < tokens.length) s.refuse(`with '${tokens[s.at]}' where -and, -or or the end belongs`)
    return { ok: true, rows }
  } catch (e) {
    if (e instanceof Refused) return refusal(`has targets '${expression}' ${e.text}`)
    throw e
  }
}

// ---- Names (ConvertTo-PreferenceTarget, decision 136) ----

const clean = (text: string) => text.replace(/[^A-Za-z0-9_]/g, '_')
const str = (v: unknown) => (typeof v === 'string' ? v : v === undefined || v === null ? '' : String(v))

/** A group's or user's account and SID, for a target that names one. */
function principalOf(t: Target): { name: string; sid?: string } | undefined {
  const f = isObj(t.field) ? t.field : {}
  if (t.kind === 'securityGroup') {
    const g = isObj(f.group) ? f.group : {}
    return { name: str(g.name), sid: str(g.sid) || undefined }
  }
  if (t.kind === 'user') return { name: str(f.name), sid: str(f.sid) || undefined }
  return undefined
}

/** Stable JSON: keys sorted, so a condition means the same however its keys are ordered. */
const stable = (v: unknown): string =>
  Array.isArray(v)
    ? `[${v.map(stable).join(',')}]`
    : isObj(v)
      ? `{${Object.keys(v)
          .sort()
          .map((k) => `${JSON.stringify(k)}:${stable(v[k])}`)
          .join(',')}}`
      : JSON.stringify(v ?? null)

/** What a condition means: a group by SID (or name), its member type and primary group; a user by SID. */
export function conditionOf(t: Target): string {
  const p = principalOf(t)
  const f = isObj(t.field) ? t.field : {}
  if (p && t.kind === 'securityGroup')
    return `securityGroup(${p.sid ?? `name:${p.name}`},${str(f.groupMemberObjectType)},${String(!!f.mustBeObjectsPrimaryGroup)})`
  if (p) return `user(${p.sid ?? `name:${p.name}`})`
  return `${t.kind}${stable(t.field)}`
}

/** What a kind other than a group or user is named for: the value it matches, or the kind alone. */
function baseOf(t: Target): string {
  const f = isObj(t.field) ? t.field : {}
  const last = (v: unknown) => str(v).slice(str(v).lastIndexOf('\\') + 1)
  switch (t.kind) {
    case 'organizationalUnit': {
      const first = str(f.distinguishedName).split(/(?<!\\),/)[0]
      return first.slice(first.indexOf('=') + 1)
    }
    case 'operatingSystem':
      return str(f.product)
    case 'computerName':
      return str(f.name)
    case 'site':
      return str(t.field)
    case 'registryMatch':
      return last(f.key)
    case 'fileMatch':
      return last(f.path)
    default:
      return t.kind
  }
}

/**
 * Names for new conditions as import derives them: a group or user for its account, its domain
 * dropped; another kind for what it matches. Where conditions of different principals derive one
 * name, each takes its domain first; a leading digit takes `_`; a name taken gets `_2`, `_3`.
 */
export function deriveNames(targets: Target[], taken: Set<string>): string[] {
  const entries = targets.map((t) => {
    const p = principalOf(t)
    if (!p) {
      const base = clean(baseOf(t))
      return { base: base || t.kind, domain: '', identity: conditionOf(t) }
    }
    const slash = p.name.lastIndexOf('\\')
    return {
      base: clean(p.name.slice(slash + 1)),
      domain: slash >= 0 ? clean(p.name.slice(0, slash)) : '',
      identity: p.sid ?? `name:${p.name}`,
    }
  })
  const lower = new Set([...taken].map((n) => n.toLowerCase()))
  return entries.map((e) => {
    const identities = new Set(
      entries.filter((x) => x.base.toLowerCase() === e.base.toLowerCase()).map((x) => x.identity),
    )
    let candidate = identities.size > 1 && e.domain ? `${e.domain}_${e.base}` : e.base
    if (/^[0-9]/.test(candidate)) candidate = `_${candidate}`
    let name = candidate
    for (let n = 2; lower.has(name.toLowerCase()); n++) name = `${candidate}_${n}`
    lower.add(name.toLowerCase())
    return name
  })
}

// ---- Writing ----

/** Every condition the rows hold, in order, collections walked. */
export const leavesOf = (rows: Row[]): Row[] => rows.flatMap((r) => (r.items ? leavesOf(r.items) : [r]))

/** The AND runs of a list: a new run starts at each OR row (the first row's join is none). */
const runsOf = (rows: Row[]): Row[][] => {
  const runs: Row[][] = []
  rows.forEach((r, i) => (i === 0 || r.join === 'or' ? runs.push([r]) : runs[runs.length - 1].push(r)))
  return runs
}

/**
 * Rows as the shortest expression PowerShell reads back as the same value (decision 600): an AND run
 * after an OR is in parentheses; a collection holding an OR list that opens an AND list is not.
 */
export function textOf(rows: Row[], leaf: (t: Target) => string): string {
  const term = (r: Row, bare = false): string => {
    if (r.target) return (r.not ? '-not ' : '') + leaf(r.target)
    const inner = textOf(r.items ?? [], leaf)
    return bare ? inner : `${r.not ? '-not ' : ''}(${inner})`
  }
  const runs = runsOf(rows)
  if (runs.length === 1) {
    const [first] = rows
    const bare = rows.length > 1 && !first.not && !!first.items && runsOf(first.items).length > 1
    return rows.map((r, i) => term(r, i === 0 && bare)).join(' -and ')
  }
  return runs
    .map((run, i) => {
      if (run.length === 1) return term(run[0])
      const text = textOf(run, leaf)
      return i === 0 ? text : `(${text})`
    })
    .join(' -or ')
}

/** Why rows cannot be written: a collection holding nothing. */
function shapeProblem(rows: Row[]): string | undefined {
  for (const r of rows) {
    if (r.items && r.items.length === 0) return 'A collection holds no conditions; add one to it or delete it.'
    const inner = r.items && shapeProblem(r.items)
    if (inner) return inner
  }
  return undefined
}

/**
 * The item's `preferenceTargets` and `targets` for these rows. A condition keeps its name; a new
 * one takes the name import would give it, or the name of the same condition already written. A
 * name no row uses is not written. No rows is `{}` and `''`.
 */
export function printTargeting(rows: Row[]): PrintResult {
  const problem = shapeProblem(rows)
  if (problem) return { ok: false, message: problem }
  const leaves = leavesOf(rows)
  const byName = new Map<string, string>()
  const byCondition = new Map<string, string>()
  const names = new Map<Row, string>()
  // Kept names first; one name meaning two conditions keeps it for the first only.
  for (const r of leaves) {
    const name = r.target!.name
    if (!name) continue
    const key = conditionOf(r.target!)
    const held = byName.get(name.toLowerCase())
    if (held !== undefined && held !== key) continue
    byName.set(name.toLowerCase(), key)
    if (!byCondition.has(key)) byCondition.set(key, name)
    names.set(r, name)
  }
  const fresh = leaves.filter((r) => !names.has(r) && !byCondition.has(conditionOf(r.target!)))
  const distinct = new Map<string, Target>()
  for (const r of fresh) if (!distinct.has(conditionOf(r.target!))) distinct.set(conditionOf(r.target!), r.target!)
  const taken = new Set([...names.values()])
  const derived = deriveNames([...distinct.values()], taken)
  ;[...distinct.keys()].forEach((key, i) => byCondition.set(key, derived[i]))
  for (const r of leaves) if (!names.has(r)) names.set(r, byCondition.get(conditionOf(r.target!))!)
  const preferenceTargets: Record<string, unknown> = {}
  for (const r of leaves) {
    const name = names.get(r)!
    if (!(name in preferenceTargets)) preferenceTargets[name] = { [r.target!.kind]: r.target!.field }
  }
  const named = new Map(leaves.map((r) => [r.target!, names.get(r)!]))
  return { ok: true, preferenceTargets, targets: textOf(rows, (t) => named.get(t)!) }
}

// ---- The editor's commands, each giving new rows ----

/** A row by its place: indices from the top, into collections. */
export function rowAt(rows: Row[], path: number[]): Row | undefined {
  const r = rows[path[0]]
  return path.length <= 1 || !r ? r : r.items && rowAt(r.items, path.slice(1))
}

/** The rows with the list holding `path` changed by `change`. */
function inList(rows: Row[], path: number[], change: (list: Row[], i: number) => Row[]): Row[] {
  if (path.length === 1) return change(rows, path[0])
  return rows.map((r, i) => (i === path[0] && r.items ? { ...r, items: inList(r.items, path.slice(1), change) } : r))
}

/** The rows with one row changed. */
export const updateRow = (rows: Row[], path: number[], change: (r: Row) => Row): Row[] =>
  inList(rows, path, (list, i) => list.map((r, j) => (j === i ? change(r) : r)))

/**
 * A row added where GPMC adds it: inside a selected collection, after any other selected row, or
 * last. It takes its list's join, AND in a list of one. Gives the rows and the new row's place.
 */
export function addRow(rows: Row[], selected: number[] | undefined, row: Row): { rows: Row[]; path: number[] } {
  const at = selected && rowAt(rows, selected)
  const joinOf = (list: Row[]) => ({ ...row, join: list[1]?.join ?? list[0]?.join ?? row.join })
  if (!selected || !at) return { rows: [...rows, joinOf(rows)], path: [rows.length] }
  if (at.items) {
    const items = [...at.items, joinOf(at.items)]
    return { rows: updateRow(rows, selected, (r) => ({ ...r, items })), path: [...selected, at.items.length] }
  }
  const i = selected.at(-1)!
  return {
    rows: inList(rows, selected, (list) => [...list.slice(0, i + 1), joinOf(list), ...list.slice(i + 1)]),
    path: [...selected.slice(0, -1), i + 1],
  }
}

/** The rows without one row (a collection goes with its rows). */
export const removeRow = (rows: Row[], path: number[]): Row[] =>
  inList(rows, path, (list, i) => list.filter((_, j) => j !== i))

/** A row moved up (-1) or down (1) within its list; its place after, or the same rows where it cannot. */
export function moveRow(rows: Row[], path: number[], by: -1 | 1): { rows: Row[]; path: number[] } {
  const i = path.at(-1)!
  const parent = path.length > 1 ? rowAt(rows, path.slice(0, -1))?.items : rows
  if (!parent || i + by < 0 || i + by >= parent.length) return { rows, path }
  const moved = inList(rows, path, (list) => {
    const next = [...list]
    ;[next[i], next[i + by]] = [next[i + by], next[i]]
    // The joins stay with the places: the first row has none, the row moved keeps the list's.
    const joins = list.map((r) => r.join)
    return next.map((r, j) => ({ ...r, join: joins[j] }))
  })
  return { rows: moved, path: [...path.slice(0, -1), i + by] }
}

// ---- Words and checks, from the catalog ----

/** Where a kind's fields sit in the catalog: `$.user.preferences.driveMaps[*].preferenceTargets.*.site`. */
export const kindId = (under: string, kind: string) => `${under}.preferenceTargets.*.${kind}`

/** The kinds the catalog lists under an item's preferenceTargets, in its order. */
export const kindsOf = (fields: CatalogEntry[], under: string): CatalogEntry[] =>
  childrenOf(fields, `${under}.preferenceTargets.*`)

const lastKey = (id: string) => id.slice(id.lastIndexOf('.') + 1)

/** A value in the catalog's words: a choice's label, an account's name, a ticked box's label. */
function wordsOf(fields: CatalogEntry[], f: CatalogEntry, v: unknown): string[] {
  if (v === undefined || v === null || v === '') return []
  if (f.type === 'boolean' && !f.values?.length) return v === true ? [f.label] : []
  const named = f.values?.find((x) => x.value === v)
  if (named) return [named.label]
  if (isObj(v)) {
    const kind = kindOf(fields, f)
    if (kind === 'account') return [str(v.name) || str(v.sid)]
    return childrenOf(fields, f.id).flatMap((k) => wordsOf(fields, k, v[lastKey(k.id)]))
  }
  return [Array.isArray(v) ? v.map(str).join(', ') : str(v)]
}

/** A condition as its row reads: the kind's label, then what it holds in the catalog's words. */
export function sentenceOf(fields: CatalogEntry[], under: string, t: Target): string {
  const f = fields.find((e) => e.id === kindId(under, t.kind))
  if (!f) return t.kind
  const words = wordsOf(fields, f, t.field).filter(Boolean)
  return words.length ? `${f.label}: ${words.join(', ')}` : `${f.label}: (not filled in)`
}

/** A row as GPMC lists it: its join (none on the first), NOT, and the condition or collection. */
export function rowWords(fields: CatalogEntry[], under: string, row: Row, first: boolean): string {
  const join = first ? '' : `${row.join.toUpperCase()} `
  const not = row.not ? 'NOT ' : ''
  return `${join}${not}${row.target ? sentenceOf(fields, under, row.target) : 'Collection'}`
}

/** The fields the catalog marks required that a value under `id` leaves out, as the form says them. */
function missingIn(
  fields: CatalogEntry[],
  rules: DeclarationRule[],
  id: string,
  v: unknown,
  valueAt: (id: string) => unknown,
): string[] {
  const obj = isObj(v) ? v : {}
  return childrenOf(fields, id).flatMap((k) => {
    const held = obj[lastKey(k.id)]
    if (ruledOut(rules, k.id, valueAt)) return []
    const required = !!k.whenLeftOut && 'required' in k.whenLeftOut
    if (held === undefined || held === null || held === '') return required ? [k.label] : []
    return missingIn(fields, rules, k.id, held, valueAt)
  })
}

/**
 * Why the rows cannot be written, naming the condition (in order, collections walked) and the
 * declaration rule under it that is broken; or the rows with each condition's left-out keys
 * dropped, as the form drops a hidden field.
 */
export function checkRows(
  fields: CatalogEntry[],
  rules: DeclarationRule[],
  under: string,
  rows: Row[],
): { ok: true; rows: Row[] } | { ok: false; message: string } {
  const labelOf = (id: string) => fields.find((f) => f.id === id)?.label ?? lastKey(id)
  let n = 0
  let failed: string | undefined
  const walk = (list: Row[]): Row[] =>
    list.map((r) => {
      if (failed) return r
      if (r.items) return { ...r, items: walk(r.items) }
      n++
      const t = r.target!
      const id = kindId(under, t.kind)
      const where = `Condition ${n} (${labelOf(id)})`
      const value = t.field
      if (value === undefined || value === null || value === '' || (isObj(value) && !Object.keys(value).length)) {
        failed = `${where}: fill it in or delete it.`
        return r
      }
      for (const rule of rules.filter((x) => x.at.includes(id))) {
        const c = checkHeld([rule], id, value, labelOf)
        if (c.message) {
          failed = `${where}: ${c.message.replace(/\.$/, '')} (declaration rule ${rule.id}).`
          return r
        }
      }
      const missing = missingIn(fields, rules, id, value, valuesIn(id, value))
      if (missing.length) {
        failed = `${where}: fill in ${missing.join(', ')}.`
        return r
      }
      const checked = checkHeld(rules, id, value, labelOf)
      return { ...r, target: { ...t, field: checked.value } }
    })
  const out = walk(rows)
  return failed ? { ok: false, message: failed } : { ok: true, rows: out }
}
