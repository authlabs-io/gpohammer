// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// GPOHammer's declaration rules (its decision 426, request R14): which fields a definition holds
// together. The catalog publishes them as data; the form reads them here, not from a description.
import type { SettingsCatalog } from '@/generated/settings-catalog'

export type DeclarationRule = SettingsCatalog['rules'][number]

/** A field's value by its catalog id, as `$.computer.firewall.inboundRules[*].protocol`. */
export type ValueAt = (id: string) => unknown

/** The place of a rule a field sits below, and the field's key relative to it (dotted where it nests). */
function placeOf(rule: DeclarationRule, id: string): { at: string; key: string } | undefined {
  for (const at of rule.at) if (id.startsWith(`${at}.`)) return { at, key: id.slice(at.length + 1) }
  return undefined
}

/** True when `key` is `named` or sits below it: a field of a governed object is governed with it. */
const isNamed = (key: string, named: string) => key === named || key.startsWith(`${named}.`)

/** True when a declared value is one of a case's values; a value the YAML holds as text matches a number. */
const isOneOf = (values: unknown[], v: unknown) =>
  v !== undefined && v !== null && values.some((x) => x === v || String(x) === String(v))

type Case = NonNullable<DeclarationRule['cases']>[number]
const named = (c: Case) => [...(c.required ?? []), ...(c.allowed ?? [])]

/** The governing key's value, or the rule's default where the key is left out (decision 480). */
function governingValue(rule: DeclarationRule, at: string, valueAt: ValueAt): unknown {
  const v = valueAt(`${at}.${rule.key}`)
  return v === undefined || v === null ? rule.default : v
}

/**
 * The variant rule that leaves a field out: a key any case names is declared only where the
 * governing key's value is in a case that names that key itself, and not at all while the
 * governing key is empty, unless the rule gives the default it counts as; a field below it goes with it. As a firewall rule's ICMP types, only with
 * protocol icmpv4 or icmpv6; a local group's `group.renameTo` only with update, though create
 * allows `group`.
 */
export function ruledOut(rules: DeclarationRule[], id: string, valueAt: ValueAt): DeclarationRule | undefined {
  return rules.find((r) => {
    const p = r.kind === 'variant' && r.key && r.cases ? placeOf(r, id) : undefined
    if (!p || p.key === r.key) return false
    const governing = [...new Set(r.cases!.flatMap(named))].filter((k) => isNamed(p.key, k))
    const v = governingValue(r, p.at, valueAt)
    return governing.some((k) => !r.cases!.some((c) => isOneOf(c.values, v) && named(c).includes(k)))
  })
}

/** True when the governing key's value picks a case that requires this field, as secure with the action "allow if secure". */
export const isRuledRequired = (rules: DeclarationRule[], id: string, valueAt: ValueAt) =>
  rules.some((r) => {
    const p = r.kind === 'variant' && r.key && r.cases ? placeOf(r, id) : undefined
    return (
      !!p && r.cases!.some((c) => isOneOf(c.values, governingValue(r, p.at, valueAt)) && c.required?.includes(p.key))
    )
  })

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v)

function getPath(obj: unknown, key: string): unknown {
  let v = obj
  for (const k of key.split('.')) {
    if (!isObj(v)) return undefined
    v = v[k]
  }
  return v
}

/** The object without a dotted key, the same object when it has none; an object left empty goes too. */
function dropPath(obj: Record<string, unknown>, key: string): Record<string, unknown> {
  const [head, ...rest] = key.split('.')
  if (!(head in obj)) return obj
  const next = { ...obj }
  if (!rest.length) delete next[head]
  else if (isObj(next[head])) {
    const inner = dropPath(next[head], rest.join('.'))
    if (inner === next[head]) return obj
    if (Object.keys(inner).length) next[head] = inner
    else delete next[head]
  }
  return next
}

/** Every key an object holds, dotted where it nests, objects included: `principal` and `principal.logonType`. */
function pathsOf(obj: Record<string, unknown>, at: string, into = new Map<string, unknown>()) {
  for (const [k, v] of Object.entries(obj)) {
    into.set(`${at}.${k}`, v)
    if (isObj(v)) pathsOf(v, `${at}.${k}`, into)
  }
  return into
}

/** Field values read from an object held at catalog id `at`, and from `outer` for any other id. */
export const valuesIn =
  (at: string, obj: unknown, outer?: ValueAt): ValueAt =>
  (id) =>
    id.startsWith(`${at}.`) ? getPath(obj, id.slice(at.length + 1)) : outer?.(id)

export type Checked = { value: unknown; message?: string }

/**
 * A structured field's value (a task's triggers) with the declaration rules applied at every object
 * inside it: keys a variant rules out are dropped, as the form drops a hidden field; a key the
 * chosen case requires, or a rule over several keys, refuses with the item's place ("Fill in Days
 * of week in Triggers, item 2."). A value nothing changes comes back as itself.
 */
export function checkHeld(
  rules: DeclarationRule[],
  id: string,
  value: unknown,
  labelOf: (id: string) => string,
  where = '',
): Checked {
  if (Array.isArray(value)) {
    let changed = false
    const out: unknown[] = []
    for (const [i, item] of value.entries()) {
      const c = checkHeld(rules, `${id}[*]`, item, labelOf, `${labelOf(id)}, item ${i + 1}`)
      if (c.message) return c
      changed ||= c.value !== item
      out.push(c.value)
    }
    return { value: changed ? out : value }
  }
  if (!isObj(value)) return { value }
  const here = rules.filter((r) => r.at.includes(id))
  const inPlace = (message: string) => (where ? `${message.slice(0, -1)} in ${where}.` : message)
  let obj = value
  for (const r of here) {
    if (r.kind !== 'variant' || !r.key || !r.cases) continue
    for (const k of new Set(r.cases.flatMap(named)))
      if (k !== r.key && ruledOut([r], `${id}.${k}`, valuesIn(id, obj))) obj = dropPath(obj, k)
  }
  const missing = here.flatMap((r) => {
    const v = r.kind === 'variant' && r.key && r.cases ? governingValue(r, id, valuesIn(id, obj)) : undefined
    const c = r.cases?.find((x) => isOneOf(x.values, v))
    return (c?.required ?? []).filter((k) => getPath(obj, k) === undefined).map((k) => labelOf(`${id}.${k}`))
  })
  if (missing.length) return { value: obj, message: inPlace(`Fill in ${missing.join(', ')}.`) }
  const [broken] = brokenRules(here, pathsOf(obj, id), labelOf)
  if (broken) return { value: obj, message: inPlace(broken.message) }
  for (const [k, v] of Object.entries(obj)) {
    const c = checkHeld(rules, `${id}.${k}`, v, labelOf, where)
    if (c.message) return c
    if (c.value !== v) obj = { ...obj, [k]: c.value }
  }
  return { value: obj }
}

/** What the form says when a rule over several keys is broken; the keys' labels in the catalog's order. */
export type Broken = { rule: DeclarationRule; message: string }

/**
 * The excludes, requiresOneOf and requiresAll rules the declared values break, each with the
 * words the form shows. A rule whose place holds nothing (an item-level target not used) is not
 * checked. `labelOf` names a field for the admin.
 */
export function brokenRules(
  rules: DeclarationRule[],
  declared: Map<string, unknown>,
  labelOf: (id: string) => string,
): Broken[] {
  const has = (id: string) => declared.get(id) !== undefined
  const broken: Broken[] = []
  for (const r of rules) {
    if (r.kind === 'variant' || !r.keys) continue
    for (const at of r.at) {
      if (![...declared.keys()].some((id) => id.startsWith(`${at}.`) && has(id))) continue
      const ids = r.keys.map((k) => `${at}.${k}`)
      const given = ids.filter(has)
      const names = ids.map(labelOf).join(', ')
      if (r.kind === 'excludes' && given.length > 1)
        broken.push({ rule: r, message: `Fill in only one of ${given.map(labelOf).join(', ')}.` })
      if (r.kind === 'requiresOneOf' && given.length === 0)
        broken.push({ rule: r, message: `Fill in one of ${names}.` })
      if (r.kind === 'requiresAll' && given.length > 0 && given.length < ids.length)
        broken.push({ rule: r, message: `Fill in all of ${names}, or none.` })
    }
  }
  return broken
}
