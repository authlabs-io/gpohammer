// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// The Security Options as GPMC lists them (D74): each registry value Windows names in sceregvl.inf is
// a setting of its own, found by its name and set by its value alone. Its path and its registry type
// are Windows' (GPOHammer decision 481), so the admin never types either.
import type { Catalog, CatalogSetting } from './catalog'
import { toPointer } from './draft-rows'
import { addItem, itemAt, keysOf, mapKeys, replaceItem } from './edit'

/** The map a GPO's security template holds the options in, by registry path. */
export const OPTIONS = '$.computer.securityTemplate.registryValues'

export type RegistryType = 'REG_SZ' | 'REG_BINARY' | 'REG_DWORD' | 'REG_MULTI_SZ'

/** How the form asks for an option's value: one of its words, its bits, a number, text, or lines of text. */
export type OptionInput =
  | { kind: 'choice'; values: { value: string; label: string }[] }
  | { kind: 'bits'; bits: { value: number; label: string }[] }
  | { kind: 'number'; unit?: string }
  | { kind: 'text' }
  | { kind: 'lines' }

export type SecurityOption = { key: string; name: string; type: RegistryType; input: OptionInput }

/** A record's words, those it holds. */
const wordsIn = (r: Record<string, string | undefined>) =>
  Object.entries(r).flatMap(([k, w]) => (w === undefined ? [] : [[k, w] as const]))

type Named = {
  type?: string
  values?: Record<string, string | undefined>
  bits?: Record<string, string | undefined>
  unit?: string
}

function inputOf(type: RegistryType, o: Named): OptionInput {
  if (o.bits) return { kind: 'bits', bits: wordsIn(o.bits).map(([v, label]) => ({ value: Number(v), label })) }
  if (o.values) return { kind: 'choice', values: wordsIn(o.values).map(([value, label]) => ({ value, label })) }
  if (o.unit) return { kind: 'number', unit: o.unit }
  if (type === 'REG_DWORD') return { kind: 'number' }
  return type === 'REG_MULTI_SZ' ? { kind: 'lines' } : { kind: 'text' }
}

/** Every option the catalog names, by name. */
export function securityOptions(catalog: Catalog): SecurityOption[] {
  return Object.entries(catalog.report.keys?.[`${OPTIONS}.*`]?.names ?? {})
    .flatMap(([key, o]) => {
      if (!o?.type) return []
      const type = o.type as RegistryType
      return [{ key, name: o.name, type, input: inputOf(type, o) }]
    })
    .sort((a, b) => a.name.localeCompare(b.name))
}

/** The option a registry path names, matched in any case as Windows reads a path. */
export function findOption(catalog: Catalog, key: string): SecurityOption | undefined {
  return securityOptions(catalog).find((o) => o.key.toLowerCase() === key.toLowerCase())
}

const wordsOf = (o: SecurityOption) =>
  [
    o.name,
    ...(o.input.kind === 'choice' ? o.input.values.map((v) => v.label) : []),
    ...(o.input.kind === 'bits' ? o.input.bits.map((b) => b.label) : []),
  ]
    .join('\n')
    .toLowerCase()

/** The options holding every word of a search in their name or their words; all of them for none. */
export function searchOptions(options: SecurityOption[], query: string): SecurityOption[] {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean)
  return words.length ? options.filter((o) => words.every((w) => wordsOf(o).includes(w))) : options
}

/** The option as the draft declares it: its key as written, and its data. */
export function declaredOption(
  text: string,
  s: CatalogSetting,
  o: SecurityOption,
): { key: string; data: unknown } | undefined {
  const key = mapKeys(text, s).find((k) => k.toLowerCase() === o.key.toLowerCase())
  return key === undefined ? undefined : { key, data: (itemAt(text, s, key) as { data?: unknown } | undefined)?.data }
}

/** Declared data as the form's text; bits start with none ticked, which is a value of its own. */
export const optionRaw = (o: SecurityOption, data: unknown): string =>
  data === undefined || data === null
    ? o.input.kind === 'bits'
      ? '0'
      : ''
    : Array.isArray(data)
      ? data.join('\n')
      : String(data)

/** The words an option's value reads as: a choice's label, its bits' names, a number with its unit, or as declared. */
export function optionWords(o: SecurityOption, data: unknown): string {
  const raw = optionRaw(o, data)
  const input = o.input
  if (input.kind === 'choice') return input.values.find((v) => v.value === raw)?.label ?? raw
  if (input.kind === 'bits') {
    const n = /^\d+$/.test(raw) ? BigInt(raw) : 0n
    return (
      input.bits
        .filter((b) => (n & BigInt(b.value)) !== 0n)
        .map((b) => b.label)
        .join(' and ') || 'None'
    )
  }
  if (input.kind === 'number' && input.unit) return `${raw} ${input.unit}`
  return raw.split('\n').join(', ')
}
type Data = { ok: true; data: unknown } | { ok: false; message: string }

/** The form's text as data of the option's type, or why it cannot be. */
export function optionData(o: SecurityOption, raw: string): Data {
  const text = raw.trim()
  if (o.input.kind === 'lines') {
    const lines = raw.replace(/\r\n/g, '\n').replace(/\n+$/, '').split('\n')
    return lines.length === 1 && lines[0] === ''
      ? { ok: false, message: 'Type at least one line.' }
      : { ok: true, data: lines }
  }
  if (o.input.kind === 'text') return text ? { ok: true, data: raw } : { ok: false, message: 'Type a value.' }
  if (!text) return { ok: false, message: o.input.kind === 'choice' ? 'Pick a value.' : 'Type a number.' }
  if (!/^\d+$/.test(text) || Number(text) > 4294967295)
    return { ok: false, message: `${text} is not a whole number from 0 to 4294967295.` }
  // REG_DWORD is a number; Windows keeps the others (REG_SZ, REG_BINARY) as their digits.
  return { ok: true, data: o.type === 'REG_DWORD' ? Number(text) : text }
}

/**
 * The draft with the option set to `data`, with Windows' type, where it is declared or added, and
 * the option's JSON pointer.
 */
export function setOption(
  text: string,
  s: CatalogSetting,
  o: SecurityOption,
  data: unknown,
): { text: string; at: string } {
  const item = { type: o.type, data }
  const was = declaredOption(text, s, o)
  const key = was?.key ?? o.key
  return {
    text: was ? replaceItem(text, s, key, item) : addItem(text, s, item, key),
    at: toPointer([...keysOf(s.entry.id)!, key]),
  }
}
