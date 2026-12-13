// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// A GPO's Delegation tab as edits (D45): a group or user added with a permission level, its level
// changed, or removed, in the GPO's draft. Made in place through the yaml library's Document, as
// edit.ts does, so the rest of the file stays as written. GPMC's words for each level are the
// schema's x-values.
import { isMap, isSeq, parseDocument, type YAMLMap, type YAMLSeq } from 'yaml'
import schema from '../../../src/schema/gpohammer.schema.json'
import type { GpoDefinition } from '@/generated/declaration'
import { WRITE } from './edit'

type Permissions = NonNullable<GpoDefinition['permissions']>
export type DelegationLevel = Permissions['delegation'][number]['level']
export type Principal = { sid: string; name: string }

type XValue = { value: DelegationLevel; label: string; meaning: string }
/** Each level, weakest first, with GPMC's label and GPOHammer's meaning. */
export const LEVELS: XValue[] = (
  schema as { $defs: { delegationEntry: { properties: { level: { 'x-values': XValue[] } } } } }
).$defs.delegationEntry.properties.level['x-values']

export const levelLabel = (level: string) => LEVELS.find((l) => l.value === level)?.label ?? level

const same = (a: string, b: string) => a.toUpperCase() === b.toUpperCase()

/**
 * Why a principal cannot be added to Delegation, or undefined when it can. The schema gives each
 * principal one line: not twice in Delegation, nor also in Security Filtering or Custom.
 */
export function addProblem(permissions: Permissions, sid: string): string | undefined {
  const named = (list: { sid: string; name: string }[] | undefined) => list?.find((p) => same(p.sid, sid))
  const d = permissions.delegation.find((x) => same(x.principal.sid, sid))
  if (d) return `${d.principal.name} is in Delegation already, with ${levelLabel(d.level)}: change its level there.`
  const f = named(permissions.securityFiltering)
  if (f) return `${f.name} is in Security Filtering, which gives it Read and Apply; a principal has one line.`
  const c = permissions.custom?.find((x) => same(x.principal.sid, sid))
  if (c) return `${c.principal.name} has custom permissions on this GPO; a principal has one line.`
  return undefined
}

function edit(
  text: string,
  change: (list: YAMLSeq, doc: ReturnType<typeof parseDocument>) => void,
  key: 'delegation' | 'securityFiltering' = 'delegation',
): string {
  const doc = parseDocument(text)
  let list = doc.getIn(['permissions', key], true)
  if (!isSeq(list)) {
    list = doc.createNode([]) as YAMLSeq
    doc.setIn(['permissions', key], list)
  }
  change(list as YAMLSeq, doc)
  return doc.toString(WRITE)
}

/** A delegation line's SID, or a Security Filtering line's (which is the principal itself). */
const sidOf = (item: unknown) => {
  const p = isMap(item) ? (item.has('principal') ? item.get('principal') : item) : undefined
  return isMap(p) && p.has('sid') ? String(p.get('sid')) : undefined
}

/** Adds a line at the end of Delegation; the text is unchanged when the principal has one. */
export function addDelegate(text: string, principal: Principal, level: DelegationLevel): string {
  return edit(text, (list, doc) => {
    if (list.items.some((x) => same(sidOf(x) ?? '', principal.sid))) return
    list.items.push(doc.createNode({ principal: { sid: principal.sid, name: principal.name }, level }) as YAMLMap)
    list.flow = false
  })
}

export function setDelegateLevel(text: string, sid: string, level: DelegationLevel): string {
  return edit(text, (list) => {
    const item = list.items.find((x) => same(sidOf(x) ?? '', sid)) as YAMLMap | undefined
    item?.set('level', level)
  })
}

export function removeDelegate(text: string, sid: string): string {
  return edit(text, (list) => {
    list.items = list.items.filter((x) => !same(sidOf(x) ?? '', sid))
  })
}

/**
 * Why a principal cannot be added to Security Filtering, or undefined when it can. One line each,
 * as for Delegation: one with a Delegation or Custom line is refused.
 */
export function filterProblem(permissions: Permissions, sid: string): string | undefined {
  const f = permissions.securityFiltering.find((p) => same(p.sid, sid))
  if (f) return `${f.name} is in Security Filtering already.`
  const d = permissions.delegation.find((x) => same(x.principal.sid, sid))
  if (d)
    return `${d.principal.name} is in Delegation with ${levelLabel(d.level)}; a principal has one line, so remove it there first.`
  const c = permissions.custom?.find((x) => same(x.principal.sid, sid))
  if (c) return `${c.principal.name} has custom permissions on this GPO; a principal has one line.`
  return undefined
}

/** Adds a principal to Security Filtering, at the end; the text is unchanged when it is there. */
export function addFilter(text: string, principal: Principal): string {
  return edit(
    text,
    (list, doc) => {
      if (list.items.some((x) => same(sidOf(x) ?? '', principal.sid))) return
      list.items.push(doc.createNode({ sid: principal.sid, name: principal.name }) as YAMLMap)
      list.flow = false
    },
    'securityFiltering',
  )
}

export function removeFilter(text: string, sid: string): string {
  return edit(
    text,
    (list) => {
      list.items = list.items.filter((x) => !same(sidOf(x) ?? '', sid))
    },
    'securityFiltering',
  )
}

const AUTHENTICATED_USERS = 'S-1-5-11'

/**
 * GPMC's warning (MS16-072): a computer reads a GPO as itself, so when Authenticated Users is not in
 * Security Filtering, Authenticated Users or Domain Computers needs Read in Delegation, or no
 * computer, nor so any user on it, can read the GPO. Undefined when one of them can.
 */
export function readWarning(permissions: Permissions): string | undefined {
  const reads = (sid: string) =>
    permissions.securityFiltering.some((p) => same(p.sid, sid)) ||
    permissions.delegation.some((d) => same(d.principal.sid, sid))
  if (reads(AUTHENTICATED_USERS)) return undefined
  const all = [
    ...permissions.securityFiltering,
    ...permissions.delegation.map((d) => d.principal),
    ...(permissions.custom ?? []).map((c) => c.principal),
  ]
  // Domain Computers anywhere, or Authenticated Users with custom rights, is taken to read it.
  if (all.some((p) => /^S-1-5-21-\d+-\d+-\d+-515$/i.test(p.sid) || same(p.sid, AUTHENTICATED_USERS))) return undefined
  return 'Neither Authenticated Users nor Domain Computers can read this GPO. Since MS16-072 a computer reads its GPOs as itself, so give one of them Read on the Delegation tab, or the GPO applies to no one.'
}

const SYSTEM = 'S-1-5-18'

/**
 * A warning when no group or user but SYSTEM holds Edit settings, delete, modify security: then no
 * admin can change the GPO's permissions, and the apply workflow, which runs as an admin, may be
 * refused when it next changes them. A Custom line may hold it, so one is taken to. Undefined when
 * someone does.
 */
export function controlWarning(permissions: Permissions): string | undefined {
  const holders = permissions.delegation.filter((d) => d.level === 'EditDeleteModifySecurity')
  if (holders.some((d) => !same(d.principal.sid, SYSTEM)) || permissions.custom?.length) return undefined
  const who = holders.length ? 'Only SYSTEM holds' : 'No group or user holds'
  return `${who} ${levelLabel('EditDeleteModifySecurity')}, so no admin could change this GPO's permissions, and apply may be refused. Give it to Domain Admins or another admin group.`
}

/** The permissions a managed GPO declares; a reference GPO has none, so it reads as an empty set. */
export const permissionsOf = (gpo: GpoDefinition): Permissions =>
  gpo.permissions ?? { securityFiltering: [], delegation: [], denyApply: [] }
