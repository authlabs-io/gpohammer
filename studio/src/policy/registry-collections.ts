// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// A side's registry collections and the registry items that sit in them (decision 529). An item
// names its collection in a list of one name; GPOHammer refuses a name the side does not declare, so
// the forms offer the declared names and flag the rest.
import { parseDocument } from 'yaml'
import { WRITE } from './edit'

export type Side = 'computer' | 'user'

const ITEM = /^\$\.(computer|user)\.preferences\.registry\[\*\]\.collection$/
const COLLECTION_NAME = /^\$\.(computer|user)\.preferences\.registryCollections\[\*\]\.name$/
const RUN_AS_USER = /^\$\.computer\.preferences\.registryCollections\[\*\]\.options\.runAsUser$/

/** The side of a registry item's `collection` field, or undefined for any other field. */
export const collectionFieldSide = (id: string): Side | undefined => ITEM.exec(id)?.[1] as Side | undefined

/** The side of a registry collection's `name` field, or undefined for any other field. */
export const collectionNameSide = (id: string): Side | undefined => COLLECTION_NAME.exec(id)?.[1] as Side | undefined

/** runAsUser is GPMC's greyed-out option on the Computer side, and GPOHammer refuses it there. */
export const isRefusedOption = (id: string) => RUN_AS_USER.test(id)

type Loose = { name?: unknown; collection?: unknown }

function read(text: string, side: Side): { collections: Loose[]; items: Loose[] } {
  try {
    const doc = parseDocument(text)
    if (doc.errors.length) return { collections: [], items: [] }
    const list = (key: string) => {
      const v = (doc.getIn([side, 'preferences', key]) as { toJSON?: () => unknown } | undefined)?.toJSON?.()
      return Array.isArray(v) ? (v as Loose[]).filter((x) => x && typeof x === 'object') : []
    }
    return { collections: list('registryCollections'), items: list('registry') }
  } catch {
    return { collections: [], items: [] }
  }
}

const nameOf = (c: Loose) => (typeof c.name === 'string' ? c.name : undefined)

/** The collection names a side declares, in order. */
export const declaredCollections = (text: string, side: Side): string[] =>
  read(text, side)
    .collections.map(nameOf)
    .filter((n): n is string => !!n)

/** The name an item sits under, or undefined when its collection is absent. */
export const collectionOf = (item: unknown): string | undefined => {
  const c = (item as Loose | undefined)?.collection
  return Array.isArray(c) ? (typeof c[0] === 'string' ? c[0] : undefined) : typeof c === 'string' ? c : undefined
}

/** Registry items that name a collection the side does not declare: GPOHammer refuses these. */
export function undeclaredCollections(text: string): { side: Side; index: number; name: string }[] {
  const found: { side: Side; index: number; name: string }[] = []
  for (const side of ['computer', 'user'] as const) {
    const { collections, items } = read(text, side)
    const declared = new Set(collections.map(nameOf))
    items.forEach((item, index) => {
      const name = collectionOf(item)
      if (name !== undefined && !declared.has(name)) found.push({ side, index, name })
    })
  }
  return found
}

/** How many of a side's registry items name this collection. */
export const itemsIn = (text: string, side: Side, name: string): number =>
  read(text, side).items.filter((i) => collectionOf(i) === name).length

/** The text with every registry item of the side that names `from` naming `to` instead. */
export function renameCollection(text: string, side: Side, from: string, to: string): string {
  const doc = parseDocument(text)
  if (doc.errors.length) return text
  const items = doc.getIn([side, 'preferences', 'registry'], true) as { items?: unknown[] } | undefined
  if (!items?.items) return text
  let changed = false
  items.items.forEach((_, i) => {
    const at = [side, 'preferences', 'registry', i, 'collection']
    const now = collectionOf(
      (doc.getIn([side, 'preferences', 'registry', i]) as { toJSON?: () => unknown })?.toJSON?.(),
    )
    if (now === from) {
      doc.setIn(at, [to])
      changed = true
    }
  })
  return changed ? doc.toString(WRITE) : text
}
