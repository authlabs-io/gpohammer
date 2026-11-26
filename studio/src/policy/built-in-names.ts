// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// GPMC's lists of built-in names in Local Users and Groups (D57). In GPMC a local group's name is
// picked from a list, such as Administrators (built-in), and GPMC writes the group's SID with it; a
// local user's list has Administrator (built-in) and Guest (built-in), written with RID_ADMIN and
// RID_GUEST. A name typed by hand goes with ''. GPOHammer publishes each list as the name field's
// catalog values, each with `with`: the sibling field a pick fills in (R21, GPOHammer decision 422).
import type { CatalogEntry } from './catalog'

/** One entry of GPMC's list: the name as GPMC shows it, what it means, and its partner's value. */
export type BuiltInName = { name: string; meaning?: string; partner: string }

/** A name field whose partner field records which built-in was picked. */
export type NamePair = { name: string; partner: string; choices: BuiltInName[] }

const keyOf = (id: string) => id.slice(id.lastIndexOf('.') + 1)

/**
 * The name/partner pair among an item's own fields (`under` is the item's prefix, as
 * `$.computer.preferences.localGroups[*]`): a field whose catalog values each fill in one sibling.
 * Undefined for an item with none.
 */
export function namePairOf(fields: CatalogEntry[], under: string): NamePair | undefined {
  const own = fields.filter((f) => f.id.startsWith(`${under}.`) && !f.id.slice(under.length + 1).includes('.'))
  for (const f of own) {
    const values = (f.values ?? []) as { value: unknown; meaning?: string; with?: Record<string, unknown> }[]
    const partner = values[0]?.with && Object.keys(values[0].with)[0]
    if (!partner || !own.some((p) => keyOf(p.id) === partner)) continue
    return {
      name: keyOf(f.id),
      partner,
      choices: values.map((v) => ({
        name: String(v.value),
        meaning: v.meaning,
        partner: String(v.with?.[partner] ?? ''),
      })),
    }
  }
  return undefined
}

/** What goes in the partner field for a name: a built-in's SID or RID, or '' for a typed name. */
export const partnerFor = (pair: NamePair, name: string) => pair.choices.find((c) => c.name === name)?.partner ?? ''
