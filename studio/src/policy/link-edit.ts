// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// Edits to a scope's link order file (D44): a link's Link Enabled and Enforced, a link added or
// removed, the order, Block Inheritance. Each is made in place through the yaml library's Document,
// as edit.ts does for a GPO, so the rest of the file stays as written. A scope with no file gets one
// named as GPOHammer's import names it (New-LinkOrderFileName).
import type { ErrorObject } from 'ajv'
import { isMap, isSeq, parse, parseDocument, stringify, type YAMLMap, type YAMLSeq } from 'yaml'
import type { Link, LinkOrder } from '@/generated/declaration'
import { checkDeclaration } from '@/lib/schemas'
import type { LoadedLinkOrder, Policy } from './load'
import { dnParts, isSiteDn, scopeTree } from './scopes'

export { isSiteDn }
import { WRITE } from './edit'

export type LinkFlag = 'enabled' | 'noOverride'

export type LinkOrderCheck = { ok: true; order: LinkOrder } | { ok: false; message: string; errors?: ErrorObject[] }

export function checkLinkOrderText(text: string): LinkOrderCheck {
  let data: unknown
  try {
    data = parse(text)
  } catch (e) {
    return { ok: false, message: `This is not valid YAML: ${(e as Error).message}` }
  }
  const checked = checkDeclaration(data)
  if (!checked.ok) return { ok: false, message: "This does not pass GPOHammer's schema.", errors: checked.errors }
  if (checked.value.kind !== 'link-order')
    return { ok: false, message: `This is a ${checked.value.kind}, not a link-order.` }
  return { ok: true, order: checked.value as LinkOrder }
}

/** One OU or site name as a level of a file name: GPOHammer's definition name rule, without the length cap. */
const level = (name: string) =>
  name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')

/**
 * The file name, without .yaml, that GPOHammer's import gives a scope's link order: the OU path from
 * the domain down, levels joined by '.'; 'domain' for the domain; 'site.<name>' for a site.
 * Undefined where GPOHammer refuses the DN.
 */
export function linkOrderFileName(dn: string): string | undefined {
  const parts = dnParts(dn)
  const site = isSiteDn(dn)
  const levels: string[] = []
  if (site) {
    const l = level(parts[0].value)
    if (!l) return undefined
    levels.push('site', l)
  }
  let inDomain = false
  for (const p of parts.slice(site ? 3 : 0)) {
    if (p.type === 'DC') inDomain = true
    else if (p.type === 'OU' && !inDomain && !site) {
      const l = level(p.value)
      if (!l) return undefined
      levels.splice(0, 0, l)
    } else return undefined
  }
  if (!inDomain) return undefined
  return levels.length ? levels.join('.') : 'domain'
}

/** A new scope's file: no links, and Block Inheritance off (a site has none). */
export function newLinkOrderText(dn: string): string {
  return stringify(
    { kind: 'link-order', scope: dn, ...(isSiteDn(dn) ? {} : { blockInheritance: false }), links: [] },
    WRITE,
  )
}

/** As the file is written: GPOHammer writes list items level with their key; a hand-written file may indent them. */
const writeAs = (text: string) => ({ ...WRITE, indentSeq: /^links:\r?\n {2}- /m.test(text) })

function edit(text: string, change: (links: YAMLSeq, doc: ReturnType<typeof parseDocument>) => void): string {
  const doc = parseDocument(text)
  let links = doc.get('links', true)
  if (!isSeq(links)) {
    links = doc.createNode([]) as YAMLSeq
    doc.set('links', links)
  }
  change(links as YAMLSeq, doc)
  return doc.toString(writeAs(text))
}

/**
 * A link's key in its file: the GPO's definition name, or for another domain's GPO (GPOHammer
 * decision 439) its domain and GUID. A definition name never holds '/', so the two cannot meet.
 */
export function linkKey(link: Pick<Link, 'gpo' | 'domain' | 'gpoId'>): string {
  return link.gpo ?? `${link.domain}/${link.gpoId}`
}

/** What a link is called where the GPO has no definition here: another domain's GPO by its GUID. */
export function foreignLinkLabel(link: Pick<Link, 'domain' | 'gpoId'>): string {
  return `${link.gpoId} in ${link.domain}`
}

const gpoOf = (item: unknown) =>
  isMap(item)
    ? linkKey({
        gpo: item.get('gpo') as string | undefined,
        domain: item.get('domain') as string | undefined,
        gpoId: item.get('gpoId') as string | undefined,
      })
    : undefined

/** Sets a link's Link Enabled or Enforced; the text is unchanged when the GPO is not linked here. */
export function setLinkFlag(text: string, gpo: string, flag: LinkFlag, value: boolean): string {
  return edit(text, (links) => {
    const item = links.items.find((x) => gpoOf(x) === gpo) as YAMLMap | undefined
    item?.set(flag, value)
  })
}

/** Adds a link at the end of the list (the lowest precedence), enabled and not enforced, as GPMC does. */
export function addLink(text: string, gpo: string): string {
  return edit(text, (links, doc) => {
    if (links.items.some((x) => gpoOf(x) === gpo)) return
    const node = doc.createNode({ gpo, enabled: true, noOverride: false }) as YAMLMap
    // Written as its neighbours are: a one-line { } map when they are.
    const first = links.items[0]
    node.flow = isMap(first) ? !!first.flow : false
    links.items.push(node)
    if (links.items.length === 1) links.flow = false
  })
}

export function removeLink(text: string, gpo: string): string {
  return edit(text, (links) => {
    links.items = links.items.filter((x) => gpoOf(x) !== gpo)
  })
}

/** Names a GPO's link by another definition name (decision 490); the rest of the file is as written. */
export function renameLinkGpo(text: string, from: string, to: string): string {
  return edit(text, (links) => {
    for (const item of links.items) if (isMap(item) && item.get('gpo') === from) item.set('gpo', to)
  })
}

/** Puts the links in this order of definition names; links not named keep their place after them. */
export function reorderLinks(text: string, order: string[]): string {
  return edit(text, (links) => {
    const at = (x: unknown) => {
      const i = order.indexOf(gpoOf(x) ?? '')
      return i < 0 ? order.length : i
    }
    links.items = [...links.items].sort((a, b) => at(a) - at(b))
  })
}

export function setBlockInheritance(text: string, value: boolean): string {
  const doc = parseDocument(text)
  doc.set('blockInheritance', value)
  return doc.toString(writeAs(text))
}

/** A scope's link order file to edit: its path, the text now (draft or file) and the file as read. */
export type LinkFile = { path: string; text: string; read: string | null }

/**
 * The file to edit for a scope: its own, or a new one named by GPOHammer's rule. Undefined when
 * GPOHammer would refuse the name, or another scope's file already has it.
 */
export function linkFileFor(policy: Policy, dn: string): LinkFile | undefined {
  const same = (l: LoadedLinkOrder) => l.order.scope.toLowerCase() === dn.toLowerCase()
  const had = policy.linkOrders.find(same)
  if (had) return { path: had.path, text: had.text, read: had.read }
  const name = linkOrderFileName(dn)
  const path = name && `policy/links/${name}.yaml`
  if (!path || policy.linkOrders.some((l) => l.path.toLowerCase() === path.toLowerCase())) return undefined
  return { path, text: newLinkOrderText(dn), read: null }
}

/**
 * The policy as its link order drafts have it (D44), by path: each drafted file's order replaced,
 * a new file added, and the tree built again. A draft that does not pass the schema is left out.
 */
export function withLinkDrafts(policy: Policy, drafts: Record<string, string>): Policy {
  const paths = Object.keys(drafts)
  if (paths.length === 0) return policy
  const linkOrders = policy.linkOrders.map((l): LoadedLinkOrder => {
    const text = drafts[l.path]
    const c = text === undefined || text === l.read ? undefined : checkLinkOrderText(text)
    return c?.ok ? { ...l, order: c.order, text: text! } : l
  })
  for (const path of paths) {
    if (linkOrders.some((l) => l.path === path)) continue
    const c = checkLinkOrderText(drafts[path])
    if (c.ok) linkOrders.push({ path, order: c.order, text: drafts[path], read: null })
  }
  return {
    ...policy,
    linkOrders,
    scopes: scopeTree(
      linkOrders.map((l) => ({ dn: l.order.scope, item: l })),
      policy.recordedScopes,
    ),
  }
}
