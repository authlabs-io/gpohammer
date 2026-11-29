// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// What a setting form starts with and what it writes, without React (D33, D36, D37): SettingForm
// keeps the boxes' state and calls these, and tests run every real item through them.
import { up, type CatalogEntry, type CatalogSetting } from '@/policy/catalog'
import {
  addItem,
  buildItem,
  emptied,
  formFields,
  itemCount,
  itemPrefix,
  keysOf,
  mapKeys,
  pick,
  relKeys,
  replaceItem,
  setValues,
  valueAt,
} from '@/policy/edit'
import { brokenRules, checkHeld, isRuledRequired, ruledOut } from '@/policy/declaration-rules'
import { toPointer } from '@/policy/draft-rows'
import { namePairOf, partnerFor, type NamePair } from '@/policy/built-in-names'
import type { TargetingWrite } from '@/policy/targeting'
import {
  collectionFieldSide,
  collectionNameSide,
  declaredCollections,
  isUnder,
  isRefusedOption,
  ownPath,
  pathOf,
  renameCollection,
  show,
} from '@/policy/registry-collections'
import { isRequired, LEFT_OUT, rawOf, valueOf, type Raw } from './form-values'

/** An item already in the setting: a copy starts as it and goes after it; an edit changes it in place. */
export type From = { item: unknown; key: number | string; as: 'copy' | 'edit' }

/** The form's state: plain boxes' text, structured fields' values, and a map item's name. */
export type FormState = {
  raw: Raw
  held: Record<string, unknown>
  name: string
  /** The Item-level targeting box was cleared on an item that had targets: both keys are removed (D487). */
  untarget?: boolean
  /** What the Targeting Editor's OK gave, written as the item's preferenceTargets then targets (D487). */
  targeting?: TargetingWrite
  /**
   * A renamed registry collection also renames it in the items that name it; on unless set to false.
   */
  renameItems?: boolean
}

/** A preference item's setting: `$.<side>.preferences.<type>`, a list or map of items (D487). */
export const isPreferenceSetting = (setting: CatalogSetting) =>
  setting.shape !== 'value' && /^\$\.(computer|user)\.preferences\.[A-Za-z]+$/.test(setting.entry.id)

/** A field of an item's targeting, kept out of the form: the Targeting Editor writes it (D486, D487). */
const isTargetingKey = (rel: string) => /^(targets|preferenceTargets)(\.|\[|$)/.test(rel)

/** True when the item names targets: GPMC's Item-level targeting box is ticked. */
export const hasTargets = (item: unknown): boolean => {
  const t = (item as { targets?: unknown } | undefined)?.targets
  return typeof t === 'string' ? t.trim() !== '' : Array.isArray(t) ? t.length > 0 : !!t
}

/**
 * A preference item's fields on GPMC's two tabs: Common is the common options and the description,
 * General the rest. Another setting has no tabs, and every field is General.
 */
export function formTabs<T extends CatalogEntry>(setting: CatalogSetting, fields: T[]): { general: T[]; common: T[] } {
  if (!isPreferenceSetting(setting)) return { general: fields, common: [] }
  const under = itemPrefix(setting)
  const rel = (f: T) => f.id.slice(under.length + 1)
  const common = fields.filter((f) => rel(f) === 'description' || rel(f).startsWith('options.'))
  return { general: fields.filter((f) => !common.includes(f)), common }
}

export function formParts(setting: CatalogSetting) {
  const { editable, left } = formFields(setting)
  const at = new Map(setting.fields.map((f, i) => [f.id, i]))
  // Every field the form shows, in the catalog's order: a rule's ICMP types beside its protocol.
  const under = itemPrefix(setting)
  // A preference item's targets are the Targeting Editor's, not boxes (D487).
  const targeting = isPreferenceSetting(setting)
    ? (f: CatalogEntry) => isTargetingKey(f.id.slice(under.length + 1))
    : () => false
  // A Computer collection has no Run in logged-on user's security context: GPOHammer refuses it.
  const skipped = (f: CatalogEntry) => targeting(f) || isRefusedOption(f.id)
  const shown = [...editable, ...left]
    .filter((f) => !skipped(f))
    .sort((a, b) => (at.get(a.id) ?? 0) - (at.get(b.id) ?? 0))
  const nameEntry = setting.shape === 'map' ? setting.fields.find((f) => f.id === under) : undefined
  return {
    editable: editable.filter((f) => !skipped(f)),
    left: left.filter((f) => !skipped(f)),
    shown,
    under,
    nameEntry,
  }
}

/** A field's value before the form changed it: in the item, in the definition, or none for a new item. */
function readStart(setting: CatalogSetting, text: string, f: CatalogEntry, from?: From): unknown {
  if (from) return pick(from.item, relKeys(f, itemPrefix(setting)))
  return setting.shape === 'value' ? valueAt(text, f.id) : undefined
}

const same = (a: unknown, b: unknown) => a === b || JSON.stringify(a) === JSON.stringify(b)

/**
 * The item's name field and the partner that records which built-in it is (D57): a local group's
 * groupName and groupSid, a local user's userName and builtInAccount. The form shows one picker for
 * both and writes the partner from the name.
 */
export function formPair(setting: CatalogSetting): (NamePair & { nameId: string; partnerId: string }) | undefined {
  const under = itemPrefix(setting)
  const pair = namePairOf(setting.fields, under)
  return pair && { ...pair, nameId: `${under}.${pair.name}`, partnerId: `${under}.${pair.partner}` }
}

/** What the form shows first: the item's values, the setting's values, or nothing for a new item. */
export function formStart(setting: CatalogSetting, text: string, from?: From): FormState {
  const { editable, left, under, nameEntry } = formParts(setting)
  const read = (f: CatalogEntry) => readStart(setting, text, f, from)
  const raw: Raw = {}
  for (const f of editable) {
    const v = rawOf(f, read(f))
    if (v !== undefined) raw[f.id] = v
  }
  // A copy named as its original would be the same rule twice, which GPOHammer refuses.
  if (from?.as === 'copy' && raw[`${under}.name`]) raw[`${under}.name`] += ' (copy)'
  const held: Record<string, unknown> = {}
  for (const f of left) {
    const v = read(f)
    if (v !== undefined) held[f.id] = v
  }
  const name = from?.as === 'edit' && nameEntry ? String(from.key) : ''
  return { raw, held, name }
}

/** A field's value as the form holds it now. */
export function valueNow(setting: CatalogSetting, state: FormState, id: string): unknown {
  const e = formParts(setting).editable.find((x) => x.id === id)
  return e ? valueOf(e, state.raw[id]) : state.held[id]
}

/**
 * True when a declaration rule leaves a field out while another field holds what the form has now
 * (ICMP types unless protocol is icmpv4 or icmpv6): it is hidden and left out.
 */
export const isHidden = (setting: CatalogSetting, state: FormState, f: CatalogEntry) =>
  !!ruledOut(setting.rules, f.id, (id) => valueNow(setting, state, id))

export type FormResult = { ok: true; text: string; at?: string } | { ok: false; message: string }

/**
 * The definition with the form's values written in, or why it cannot be. Not checked against the
 * schema, but a registry item or collection may sit only in a collection its side declares, a
 * collection may not sit in itself or under itself, a side holds one collection of a path, and a
 * collection renamed or moved takes what it holds along (decisions 529, 531).
 */
export function formApply(setting: CatalogSetting, text: string, state: FormState, from?: From): FormResult {
  const result = formWrite(setting, text, state, from)
  if (!result.ok) return result
  const collection = setting.fields.find((f) => collectionFieldSide(f.id))
  const side = collection && collectionFieldSide(collection.id)
  const parent = collection && pathOf({ collection: valueNow(setting, state, collection.id) })
  if (side && parent?.length && !declaredCollections(result.text, side).some((d) => same(d, parent)))
    return {
      ok: false,
      message: `The side has no registry collection ${show(parent)}. Add it under Registry collections first, or pick none.`,
    }
  const nameField = setting.fields.find((f) => collectionNameSide(f.id))
  const cside = nameField && collectionNameSide(nameField.id)
  if (!cside || !nameField) return result
  const was = ownPath(from?.item)
  const now = valueNow(setting, state, nameField.id)
  if (typeof now !== 'string' || now === '') return result
  const here = [...(parent ?? []), now]
  if (from?.as === 'edit' && was && parent && isUnder(parent, was))
    return { ok: false, message: `A collection cannot sit in itself or under itself: ${show(parent)}.` }
  if (declaredCollections(result.text, cside).filter((d) => same(d, here)).length > 1)
    return {
      ok: false,
      message: `The side already has a registry collection ${show(here)}. Pick another name or parent.`,
    }
  if (from?.as === 'edit' && was && !same(was, here) && state.renameItems !== false)
    return { ...result, text: renameCollection(result.text, cside, was, here) }
  return result
}

function formWrite(setting: CatalogSetting, text: string, state: FormState, from?: From): FormResult {
  const { editable, left, under, nameEntry } = formParts(setting)
  const hidden = (f: CatalogEntry) => isHidden(setting, state, f)
  const original = (f: CatalogEntry) => readStart(setting, text, f, from)
  // A field the admin left as it was keeps its value as written: an empty list or text, a trailing
  // space, a number written as text. Only what was changed is read back from its box.
  const plain = (f: CatalogEntry) => {
    const was = original(f)
    if (state.raw[f.id] === rawOf(f, was) || (state.raw[f.id] === undefined && rawOf(f, was) === LEFT_OUT)) return was
    const v = valueOf(f, state.raw[f.id])
    // A field that takes one value or a list (a registry value's data) is a list only with several
    // lines, or when it was one.
    if (Array.isArray(v) && v.length === 1 && f.type.split('|').length > 1 && !Array.isArray(was)) return v[0]
    return v
  }
  const structured = (f: CatalogEntry) => {
    const was = original(f)
    return same(state.held[f.id], was) ? was : emptied(state.held[f.id])
  }
  // The Item-level targeting box cleared: the item no longer names targets (D487).
  // The Targeting Editor's conditions, or none at all, which is the box cleared.
  const t = state.targeting
  const untargeted: [string, unknown][] =
    state.untarget || t?.targets === ''
      ? [`${under}.targets`, `${under}.preferenceTargets`].map((id) => [id, undefined])
      : []
  const targeted: [string, unknown][] =
    t && t.targets !== ''
      ? [
          [`${under}.preferenceTargets`, t.preferenceTargets],
          [`${under}.targets`, t.targets],
        ]
      : []
  const pairs = [
    ...untargeted,
    ...editable.map((f) => [f.id, hidden(f) ? undefined : plain(f)] as [string, unknown]),
    ...left.map((f) => [f.id, hidden(f) ? undefined : structured(f)] as [string, unknown]),
    ...targeted,
  ]
  // A local group's SID or a local user's RID_ADMIN goes with the name, as GPMC writes it: a
  // built-in's for a name picked from the list, '' for a typed one (D57). A name left as it was
  // keeps the partner as written.
  const pair = formPair(setting)
  if (pair) {
    const name = pairs.find((p) => p[0] === pair.nameId)
    const partner = pairs.find((p) => p[0] === pair.partnerId)
    const nameEntry = editable.find((f) => f.id === pair.nameId)
    const changed = !nameEntry || state.raw[pair.nameId] !== rawOf(nameEntry, original(nameEntry))
    if (name && partner && typeof name[1] === 'string' && (changed || partner[1] === undefined))
      partner[1] = partnerFor(pair, name[1])
  }
  const declared = new Map(pairs)
  const now = (id: string) => declared.get(id)
  const missing = [...editable, ...left].filter(
    (f) =>
      !hidden(f) &&
      declared.get(f.id) === undefined &&
      ((isRequired(f) && up(f.id) === under && editable.includes(f)) || isRuledRequired(setting.rules, f.id, now)),
  )
  const n = state.name.trim()
  if (nameEntry && !n) missing.unshift(nameEntry)
  if (missing.length) return { ok: false, message: `Fill in ${missing.map((f) => f.label).join(', ')}.` }
  const labelOf = (id: string) => setting.fields.find((f) => f.id === id)?.label ?? id
  const [broken] = brokenRules(setting.rules, declared, labelOf)
  if (broken) return { ok: false, message: broken.message }
  // The rules inside a structured field, as a task's triggers by their type.
  for (const p of pairs) {
    if (p[1] === undefined || !left.some((f) => f.id === p[0])) continue
    const checked = checkHeld(setting.rules, p[0], p[1], labelOf)
    if (checked.message) return { ok: false, message: checked.message }
    p[1] = checked.value
  }
  try {
    if (setting.shape === 'value') return { ok: true, text: setValues(text, pairs) }
    const item = buildItem(
      pairs.map(([id, v]) => [relKeys({ id } as CatalogEntry, under), v]),
      from?.item,
    )
    const editing = from?.as === 'edit'
    // The same item twice adds nothing, and GPOHammer refuses some outright (a registry key and value).
    if (from?.as === 'copy' && setting.shape === 'list' && same(item, from.item))
      return { ok: false, message: 'The copy is the same as the original. Change something in it first.' }
    if (nameEntry && mapKeys(text, setting).includes(n) && !(editing && n === String(from.key)))
      return { ok: false, message: `${setting.entry.label} already has ${n}.` }
    const keys = keysOf(setting.entry.id)!
    if (editing)
      return {
        ok: true,
        text: replaceItem(text, setting, from.key, item, nameEntry ? n : undefined),
        at: toPointer([...keys, nameEntry ? n : from.key]),
      }
    const after = typeof from?.key === 'number' ? from.key : undefined
    return {
      ok: true,
      text: addItem(text, setting, item, n || undefined, after),
      at: toPointer([
        ...keys,
        setting.shape === 'map' ? n : after !== undefined ? after + 1 : itemCount(text, setting),
      ]),
    }
  } catch (e) {
    return { ok: false, message: (e as Error).message }
  }
}
