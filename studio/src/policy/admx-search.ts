// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// The ADMX catalog's policies in Add GPO setting (D40): GPMC's category folders under each side's
// Administrative Templates, and a search over the policies' words beside the settings catalog's.
import type { AdmxCatalog, AdmxCatalogEntry } from './admx-catalog'
import type { Catalog, CatalogNode } from './catalog'

/** A policy as the search lists it: its entry, the category folder it sits in, its search text. */
export type AdmxPolicy = { entry: AdmxCatalogEntry; node: string; text: string }

export type AdmxTree = {
  /** The settings catalog with the policies' category folders added. */
  catalog: Catalog
  policies: AdmxPolicy[]
}

/** A category folder's id: its side's Administrative Templates node, then the category path. */
const folderId = (base: string, parts: string[]) => [base, ...parts].join(' > ')

/**
 * Adds a folder for each category the catalog's policies sit in, under the side's Administrative
 * Templates node, before its own children (All Settings, Extra Registry Settings) as GPMC lists
 * them, and sorted by name.
 */
export function admxTree(catalog: Catalog, admx: AdmxCatalog): AdmxTree {
  const nodes = new Map(catalog.nodes)
  const added = new Map<string, CatalogNode[]>()
  const policies: AdmxPolicy[] = []
  for (const entry of admx.entries) {
    const base = nodes.get(entry.node)
    if (!base) continue
    const parts = entry.display.split(' > ').slice(0, -1)
    let parent = base.id
    parts.forEach((label, i) => {
      const id = folderId(base.id, parts.slice(0, i + 1))
      if (!nodes.has(id)) {
        const node: CatalogNode = {
          id,
          parent,
          label,
          gpmc: [base.gpmc, ...parts.slice(0, i + 1)].join(' > '),
        }
        nodes.set(id, node)
        added.set(parent, [...(added.get(parent) ?? []), node])
      }
      parent = id
    })
    const text = [
      entry.label,
      entry.display,
      entry.description,
      entry.policy,
      ...entry.elements.map((e) => e.label),
      ...entry.presentation.map((p) => p.text ?? ''),
    ]
      .join('\n')
      .toLowerCase()
    policies.push({ entry, node: parent, text })
  }
  const children = new Map(catalog.children)
  const byLabel = (a: CatalogNode, b: CatalogNode) => a.label.localeCompare(b.label)
  for (const [parent, kids] of added) children.set(parent, [...kids.sort(byLabel), ...(children.get(parent) ?? [])])
  return { catalog: { ...catalog, nodes, children }, policies }
}

/** True when `node` is `under` or below it, by the tree's parents. */
export function inFolder(catalog: Catalog, node: string, under: string): boolean {
  for (let n = catalog.nodes.get(node); n; n = n.parent ? catalog.nodes.get(n.parent) : undefined)
    if (n.id === under) return true
  return false
}

/**
 * Policies holding every word of the query in their label, path, help, name or options' words;
 * those whose label holds every word first, then by path.
 */
export function searchAdmx(policies: AdmxPolicy[], query: string): AdmxPolicy[] {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean)
  const found = words.length ? policies.filter((p) => words.every((w) => p.text.includes(w))) : policies
  if (!words.length) return found
  const inLabel = (p: AdmxPolicy) => words.every((w) => p.entry.label.toLowerCase().includes(w))
  return [...found.filter(inLabel), ...found.filter((p) => !inLabel(p))]
}

/** Adds the policies to the tree's counts. */
export function countPolicies(catalog: Catalog, found: { node: string }[], counts: Map<string, number>) {
  for (const p of found)
    for (let n = catalog.nodes.get(p.node); n; n = n.parent ? catalog.nodes.get(n.parent) : undefined)
      counts.set(n.id, (counts.get(n.id) ?? 0) + 1)
  return counts
}
