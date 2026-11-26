// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

export type Selection =
  | { kind: 'scope'; dn: string; focus?: ScopeFocus }
  | { kind: 'gpo'; definition: string; focus?: Focus }
  | { kind: 'gpos' }
  | { kind: 'wmi'; definition?: string }
  | { kind: 'blueprints' }
  | { kind: 'blueprint'; name: string }
  | { kind: 'problems' }
  | { kind: 'drift' }
  | { kind: 'modeling' }
  | { kind: 'propose' }

/**
 * A setting to show on a GPO's page, picked in Find a setting: its catalog entry and node. `n`
 * changes on every pick, so picking the same setting again shows it again. A change made from Find a
 * setting says what changed (`note`) and points at the item it added (`item`, a JSON pointer).
 */
export type Focus = { entry: string; node: string; n: number; note?: string; item?: string }

/** What a change from a menu did to a scope's link order (D44), and the tab to show it on. `n` changes on each. */
export type ScopeFocus = { note: string; tab: 'linked' | 'details'; n: number }

/** The same page; a focus is where on the page, not which page. */
const pageOf = (s: Selection) => JSON.stringify({ ...s, focus: undefined })
export const sameSelection = (a: Selection, b: Selection) => pageOf(a) === pageOf(b)
