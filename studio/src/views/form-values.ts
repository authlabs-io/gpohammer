// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// A form box's text and the YAML value it stands for, by the catalog field's type (D33).
import type { CatalogEntry } from '@/policy/catalog'

/** What a box holds before it becomes YAML: text, or one line per list item. */
export type Raw = Record<string, string>

export const LEFT_OUT = ''

export const isList = (f: CatalogEntry) =>
  f.type === 'list' || f.type === 'choice|list' || f.type === 'string|integer|list'
export const isRequired = (f: CatalogEntry) => !!f.whenLeftOut && 'required' in f.whenLeftOut
export const leftOutMeans = (f: CatalogEntry) =>
  f.whenLeftOut && 'means' in f.whenLeftOut ? f.whenLeftOut.means : undefined
/** Takes a typed number beside its named values, as an ICMP code: Any, or a number. */
export const takesNumber = (f: CatalogEntry) => f.type.split('|').includes('integer')
/** A pick from a fixed list: a choice or a boolean with nothing typed in. */
export const isPick = (f: CatalogEntry) =>
  !isList(f) &&
  (f.type === 'boolean' || (f.type.startsWith('choice') && (f.values?.length ?? 0) > 0 && !takesNumber(f)))

/** The values a pick offers; a boolean with none named offers Enabled and Disabled. */
export const picks = (f: CatalogEntry) =>
  f.values?.length
    ? f.values
    : [
        { value: true, label: 'Enabled' },
        { value: false, label: 'Disabled' },
      ]

/** Whether a check box field's box is ticked: only a declared true ticks it. */
export const isTicked = (f: CatalogEntry, raw: string | undefined) =>
  raw !== undefined && raw !== LEFT_OUT && picks(f)[Number(raw)]?.value === true

/** A check box's box text: true when ticked, left out when not, so false is never written. */
export const tickedRaw = (f: CatalogEntry, ticked: boolean) =>
  ticked ? String(picks(f).findIndex((p) => p.value === true)) : LEFT_OUT

/** Typed text as the value the schema wants: a number or true/false where the field's type allows one. */
export function scalar(f: CatalogEntry, text: string): unknown {
  const t = text.trim()
  const types = f.type.split('|')
  if (types.includes('integer') && /^-?\d+$/.test(t)) return Number(t)
  if (types.includes('boolean') && /^(true|false)$/i.test(t)) return t.toLowerCase() === 'true'
  const v = f.values?.find((x) => String(x.value) === t || x.label === t)
  return v ? v.value : t
}

/** A box's text as the field's value, or undefined to leave the field out. */
export function valueOf(f: CatalogEntry, raw: string | undefined): unknown {
  if (raw === undefined || raw.trim() === '') return undefined
  if (isPick(f)) return picks(f)[Number(raw)]?.value
  if (isList(f))
    return raw
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean)
      .map((l) => scalar(f, l))
  return scalar(f, raw)
}

/** A value read from the definition as a box's text. */
export function rawOf(f: CatalogEntry, v: unknown): string | undefined {
  if (v === undefined || v === null) return undefined
  if (isPick(f)) {
    const i = picks(f).findIndex((p) => p.value === v)
    return i < 0 ? undefined : String(i)
  }
  if (Array.isArray(v)) return v.map(String).join('\n')
  return typeof v === 'object' ? undefined : String(v)
}
