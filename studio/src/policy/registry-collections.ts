// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// A side's registry collections and the registry items that sit in them (decisions 529, 531). A
// collection or an item names its place as a path of collection names, outermost first; GPOHammer
// refuses a path no declared collection has, so the forms offer the declared paths and flag the rest.
import { parseDocument } from 'yaml'
import { WRITE } from './edit'

export type Side = 'computer' | 'user'

/** A collection's place: the names of the collections around it, outermost first; empty at the top. */
export type Path = string[]

const FIELD = /^\$\.(computer|user)\.preferences\.registry(?:Collections)?\[\*\]\.collection$/
const COLLECTION_NAME = /^\$\.(computer|user)\.preferences\.registryCollections\[\*\]\.name$/
const RUN_AS_USER = /^\$\.computer\.preferences\.registryCollections\[\*\]\.options\.runAsUser$/

/**
 * The side of a registry item's or a registry collection's `collection` field (a path), or
 * undefined for any other field.
 */
export const collectionFieldSide = (id: string): Side | undefined => FIELD.exec(id)?.[1] as Side | undefined

/** Whether the field is a registry collection's own `collection` (its parent), not an item's. */
export const isParentField = (id: string) => /registryCollections\[\*\]\.collection$/.test(id)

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

/** The path an item or collection names as its `collection`: a list of names, or one written bare. */
export const pathOf = (x: unknown): Path => {
  const c = (x as Loose | undefined)?.collection
  if (Array.isArray(c)) return c.filter((p): p is string => typeof p === 'string')
  return typeof c === 'string' && c !== '' ? [c] : []
}

/** A collection's own path: where it sits, then its name; undefined when it has no name. */
export const ownPath = (c: unknown): Path | undefined => {
  const name = (c as Loose | undefined)?.name
  return typeof name === 'string' && name !== '' ? [...pathOf(c), name] : undefined
}

/** A path as the admin reads it: `Alpha / Beta`. */
export const show = (p: Path) => p.join(' / ')

/** The text of a path in a form's box: one name a line. */
export const lines = (p: Path) => p.join('\n')

export const same = (a: Path, b: Path) => a.length === b.length && a.every((n, i) => n === b[i])

/** Whether `p` is `prefix` or lies under it. */
export const isUnder = (p: Path, prefix: Path) => p.length >= prefix.length && prefix.every((n, i) => p[i] === n)

/** The paths of the collections a side declares, in order. */
export const declaredCollections = (text: string, side: Side): Path[] =>
  read(text, side)
    .collections.map(ownPath)
    .filter((p): p is Path => !!p)

/**
 * The collections a side declares as a tree: each one's index in `registryCollections` and how deep
 * it sits, a collection before the ones under it, siblings in declared order. A collection whose
 * parent is not declared comes last, at its written depth.
 */
export function collectionTree(text: string, side: Side): { index: number; depth: number; path: Path }[] {
  const all = read(text, side).collections.map((c, index) => ({ index, own: ownPath(c), parent: pathOf(c) }))
  const done: { index: number; depth: number; path: Path }[] = []
  const placed = new Set<number>()
  const walk = (parent: Path, depth: number) => {
    for (const c of all) {
      if (placed.has(c.index) || !c.own || !same(c.parent, parent)) continue
      placed.add(c.index)
      done.push({ index: c.index, depth, path: c.own })
      walk(c.own, depth + 1)
    }
  }
  walk([], 0)
  for (const c of all)
    if (!placed.has(c.index) && c.own) done.push({ index: c.index, depth: c.parent.length, path: c.own })
  return done
}

/** The collections and items that name a path no declared collection has: GPOHammer refuses these. */
export function undeclaredCollections(
  text: string,
): { side: Side; list: 'registry' | 'registryCollections'; index: number; name: string }[] {
  const found: { side: Side; list: 'registry' | 'registryCollections'; index: number; name: string }[] = []
  for (const side of ['computer', 'user'] as const) {
    const { collections, items } = read(text, side)
    const declared = collections.map(ownPath).filter((p): p is Path => !!p)
    const check = (list: 'registry' | 'registryCollections', xs: Loose[]) =>
      xs.forEach((x, index) => {
        const p = pathOf(x)
        if (p.length && !declared.some((d) => same(d, p))) found.push({ side, list, index, name: show(p) })
      })
    check('registryCollections', collections)
    check('registry', items)
  }
  return found
}

/** How many of a side's registry items sit in this collection or under it. */
export const itemsIn = (text: string, side: Side, path: Path): number =>
  read(text, side).items.filter((i) => isUnder(pathOf(i), path)).length

/** How many collections of a side sit under this one. */
export const collectionsUnder = (text: string, side: Side, path: Path): number =>
  read(text, side).collections.filter((c) => pathOf(c).length > 0 && isUnder(pathOf(c), path)).length

/**
 * The text with every registry item and collection of the side that sits at or under `from` put at
 * `to` instead: the places of what a renamed or moved collection holds.
 */
export function renameCollection(text: string, side: Side, from: Path, to: Path): string {
  const doc = parseDocument(text)
  if (doc.errors.length) return text
  let changed = false
  for (const list of ['registry', 'registryCollections']) {
    const seq = doc.getIn([side, 'preferences', list], true) as { items?: unknown[] } | undefined
    seq?.items?.forEach((_, i) => {
      const at = [side, 'preferences', list, i]
      const now = pathOf((doc.getIn(at) as { toJSON?: () => unknown })?.toJSON?.())
      if (now.length && isUnder(now, from)) {
        doc.setIn([...at, 'collection'], [...to, ...now.slice(from.length)])
        changed = true
      }
    })
  }
  return changed ? doc.toString(WRITE) : text
}
