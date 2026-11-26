// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// New GPO (B7, D42): a GPO definition with only what GPOHammer requires, and the permissions GPMC
// gives a new GPO. Apply creates the GPO from it (New-GPO) and binds it; the Studio only writes the file.
import { stringify } from 'yaml'
import { setValues } from './edit'
import type { Policy } from './load'

/** GPOHammer's rule for a definition name: the file name without `.yaml`. */
export const DEFINITION_NAME = /^[a-z0-9-]{1,64}$/

/** A definition name made from a GPO's name: lower case, each run of other characters one hyphen. */
export function definitionNameFrom(name: string): string {
  return name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64)
    .replace(/-+$/, '')
}

type Principal = { sid: string; name: string }

/**
 * The domain's Domain Admins (RID 512) and Enterprise Admins (519), as the repo's GPOs name them
 * most often; undefined when no GPO names one.
 */
export function domainGroups(policy: Policy): { domainAdmins?: Principal; enterpriseAdmins?: Principal } {
  const counts = new Map<string, { p: Principal; n: number }>()
  for (const g of policy.gpos)
    for (const d of g.gpo.permissions?.delegation ?? []) {
      const p = d.principal
      if (!/-51[29]$/.test(p.sid)) continue
      const k = `${p.sid}|${p.name}`
      counts.set(k, { p: { sid: p.sid, name: p.name }, n: (counts.get(k)?.n ?? 0) + 1 })
    }
  const top = (rid: string) =>
    [...counts.values()].filter((x) => x.p.sid.endsWith(`-${rid}`)).sort((a, b) => b.n - a.n)[0]?.p
  return { domainAdmins: top('512'), enterpriseAdmins: top('519') }
}

const WRITE = { lineWidth: 0, indentSeq: false } as const

/**
 * A comment as GPOHammer takes it: line breaks plain, no carriage return, undefined when it holds
 * nothing but spaces (decision 473: an empty box leaves `comment` out).
 */
export function commentFrom(text: string): string | undefined {
  const plain = text.replace(/\r\n?/g, '\n')
  return plain.trim() ? plain : undefined
}

/** The new GPO's file: GPMC's default permissions, both halves enabled, no settings, any comment. */
export function newGpoText(name: string, groups: ReturnType<typeof domainGroups>, comment?: string): string {
  const edit = (principal: Principal) => ({ principal, level: 'EditDeleteModifySecurity' })
  const delegation = [
    edit({ sid: 'S-1-5-18', name: 'NT AUTHORITY\\SYSTEM' }),
    ...(groups.domainAdmins ? [edit(groups.domainAdmins)] : []),
    ...(groups.enterpriseAdmins ? [edit(groups.enterpriseAdmins)] : []),
    { principal: { sid: 'S-1-5-9', name: 'NT AUTHORITY\\ENTERPRISE DOMAIN CONTROLLERS' }, level: 'Read' },
  ]
  return stringify(
    {
      kind: 'gpo',
      name,
      status: 'AllSettingsEnabled',
      ...(comment === undefined ? {} : { comment }),
      permissions: {
        securityFiltering: [{ sid: 'S-1-5-11', name: 'NT AUTHORITY\\Authenticated Users' }],
        delegation,
        denyApply: [],
      },
    },
    WRITE,
  )
}

/** Why a GPO cannot take this name, or [] when it can; `self` is the GPO being renamed. */
export function nameProblems(policy: Policy, name: string, self?: string): string[] {
  const n = name.trim()
  if (!n) return ['Give the GPO a name.']
  if (n !== name) return ['The name cannot start or end with a space.']
  const same = policy.gpos.find((g) => g.definition !== self && g.gpo.name.toLowerCase() === n.toLowerCase())
  return same ? [`A GPO named “${same.gpo.name}” exists (${same.definition}).`] : []
}

/** A GPO's text under another name: Rename, and Duplicate's copy. Everything else stays as written. */
export const renamedText = (text: string, name: string) => setValues(text, [['$.name', name]])

/** GPMC's name for a copy: "Copy of X", then "Copy (2) of X" while that is taken. */
export function copyName(policy: Policy, name: string): string {
  const taken = new Set(policy.gpos.map((g) => g.gpo.name.toLowerCase()))
  let n = 1
  const at = () => (n === 1 ? `Copy of ${name}` : `Copy (${n}) of ${name}`)
  while (taken.has(at().toLowerCase())) n++
  return at()
}

/** Why the name and definition name cannot be used, or [] when they can. */
export function newGpoProblems(policy: Policy, name: string, definition: string): string[] {
  const problems = nameProblems(policy, name)
  if (!DEFINITION_NAME.test(definition))
    problems.push('The definition name is 1 to 64 lower-case letters, digits and hyphens.')
  else if (policy.gpos.some((g) => g.definition === definition)) problems.push(`policy/gpos/${definition}.yaml exists.`)
  return problems
}
