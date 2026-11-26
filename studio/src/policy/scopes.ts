// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// The domain and OU tree (D23), and the sites: every scope policy/scopes.yaml records (R4, D58)
// and every scope a link order file names. Without a scopes file, a scope with no link order file
// appears only as the parent of one that has.

export type ScopeNode<T> = {
  dn: string
  name: string
  isDomain: boolean
  /** A site, under the tree's Sites folder, not under the domain. */
  isSite: boolean
  /** The scope's objectGUID, from policy/scopes.yaml. */
  guid?: string
  /** The scope's link order file, when it has one. */
  item?: T
  children: ScopeNode<T>[]
}

/** A DN's parts, split on the commas that are not escaped. */
export function dnParts(dn: string): { type: string; value: string }[] {
  const parts: string[] = []
  let current = ''
  for (let i = 0; i < dn.length; i++) {
    if (dn[i] === '\\' && i + 1 < dn.length) current += dn[i] + dn[++i]
    else if (dn[i] === ',') {
      parts.push(current)
      current = ''
    } else current += dn[i]
  }
  parts.push(current)
  return parts.map((p) => {
    const eq = p.indexOf('=')
    return {
      type: p.slice(0, eq).trim().toUpperCase(),
      value: p
        .slice(eq + 1)
        .trim()
        .replace(/\\(.)/g, '$1'),
    }
  })
}

/** What GPMC calls a scope: the domain's DNS name, or the OU's name. */
export const scopeName = (dn: string) => (isDomainDn(dn) ? domainName(dn) : dnParts(dn)[0].value)

export const isDomainDn = (dn: string) => dnParts(dn).every((p) => p.type === 'DC')
export const domainName = (dn: string) =>
  dnParts(dn)
    .filter((p) => p.type === 'DC')
    .map((p) => p.value)
    .join('.')

/** A site's DN: CN=<site>,CN=Sites,CN=Configuration,DC=… GPMC offers no Block Inheritance there. */
export function isSiteDn(dn: string): boolean {
  const p = dnParts(dn)
  return (
    p.length >= 3 &&
    p[0].type === 'CN' &&
    p[1].type === 'CN' &&
    p[1].value === 'Sites' &&
    p[2].type === 'CN' &&
    p[2].value === 'Configuration'
  )
}

/**
 * The tree: one root per domain, each OU under its parent, children by name; then each site as a
 * root of its own. `recorded` is policy/scopes.yaml's scopes, each a node with or without a file.
 */
export function scopeTree<T>(
  items: { dn: string; item: T }[],
  recorded: { dn: string; guid: string }[] = [],
): ScopeNode<T>[] {
  const nodes = new Map<string, ScopeNode<T>>()
  const roots: ScopeNode<T>[] = []

  function node(dn: string): ScopeNode<T> {
    const key = dn.toLowerCase()
    const found = nodes.get(key)
    if (found) return found
    const parts = dnParts(dn)
    const domain = parts.every((p) => p.type === 'DC')
    const site = isSiteDn(dn)
    const made: ScopeNode<T> = {
      dn,
      name: domain ? domainName(dn) : parts[0].value,
      isDomain: domain,
      isSite: site,
      children: [],
    }
    nodes.set(key, made)
    const parent = dn.slice(rawFirstLength(dn) + 1)
    if (domain || site || !parent) roots.push(made)
    else node(parent).children.push(made)
    return made
  }

  for (const { dn, guid } of recorded) node(dn).guid = guid
  for (const { dn, item } of items) node(dn).item = item
  const sort = (list: ScopeNode<T>[]) => {
    list.sort((a, b) => a.name.localeCompare(b.name))
    list.forEach((n) => sort(n.children))
  }
  sort(roots)
  roots.sort((a, b) => Number(a.isSite) - Number(b.isSite)) // stable: domains, then sites
  return roots
}

/** Where the first RDN ends in the raw DN, skipping escaped commas. */
function rawFirstLength(dn: string): number {
  for (let i = 0; i < dn.length; i++) {
    if (dn[i] === '\\') i++
    else if (dn[i] === ',') return i
  }
  return dn.length
}
