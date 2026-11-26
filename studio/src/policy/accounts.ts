// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// The accounts an account box can offer: every { sid, name } the repo's GPO definitions already
// write, and Windows' well-known accounts. The Studio has no domain access (D19), so it cannot look
// an account up; plan checks each name still matches its SID (ADR-0009).
import { parse } from 'yaml'

export type Account = { sid: string; name: string; from: string }

/** Accounts every Windows computer has, named as Windows translates their SIDs. */
export const WELL_KNOWN: Account[] = [
  ['S-1-1-0', 'Everyone'],
  ['S-1-5-11', 'NT AUTHORITY\\Authenticated Users'],
  ['S-1-5-18', 'NT AUTHORITY\\SYSTEM'],
  ['S-1-5-19', 'NT AUTHORITY\\LOCAL SERVICE'],
  ['S-1-5-20', 'NT AUTHORITY\\NETWORK SERVICE'],
  ['S-1-5-2', 'NT AUTHORITY\\NETWORK'],
  ['S-1-5-4', 'NT AUTHORITY\\INTERACTIVE'],
  ['S-1-5-6', 'NT AUTHORITY\\SERVICE'],
  ['S-1-5-9', 'NT AUTHORITY\\ENTERPRISE DOMAIN CONTROLLERS'],
  ['S-1-5-32-544', 'BUILTIN\\Administrators'],
  ['S-1-5-32-545', 'BUILTIN\\Users'],
  ['S-1-5-32-546', 'BUILTIN\\Guests'],
  ['S-1-5-32-548', 'BUILTIN\\Account Operators'],
  ['S-1-5-32-549', 'BUILTIN\\Server Operators'],
  ['S-1-5-32-550', 'BUILTIN\\Print Operators'],
  ['S-1-5-32-551', 'BUILTIN\\Backup Operators'],
  ['S-1-5-32-555', 'BUILTIN\\Remote Desktop Users'],
  ['S-1-5-32-580', 'BUILTIN\\Remote Management Users'],
].map(([sid, name]) => ({ sid, name, from: 'Windows' }))

/**
 * A domain's built-in groups, by the RID that ends their SID (the same in every domain). Not the
 * built-in Administrator (500): domains often rename it, and the Studio cannot look up its name, so
 * it is offered only by the name a GPO definition already gives it.
 */
const DOMAIN_RIDS: [number, string][] = [
  [512, 'Domain Admins'],
  [513, 'Domain Users'],
  [514, 'Domain Guests'],
  [515, 'Domain Computers'],
  [516, 'Domain Controllers'],
  [517, 'Cert Publishers'],
  [520, 'Group Policy Creator Owners'],
  [521, 'Read-only Domain Controllers'],
  [522, 'Cloneable Domain Controllers'],
  [525, 'Protected Users'],
  [526, 'Key Admins'],
  [553, 'RAS and IAS Servers'],
  [571, 'Allowed RODC Password Replication Group'],
  [572, 'Denied RODC Password Replication Group'],
]
/** Those only the forest root domain has. */
const FOREST_RIDS: [number, string][] = [
  [498, 'Enterprise Read-only Domain Controllers'],
  [518, 'Schema Admins'],
  [519, 'Enterprise Admins'],
  [527, 'Enterprise Key Admins'],
]

/**
 * The built-in groups of each domain whose principals a GPO's permissions name. A GPO's permissions
 * name domain principals (an import always names Domain Admins), so a SID there gives the domain's
 * SID and a name gives its NetBIOS name. A local computer's SID, as in a settings item, is never
 * taken for a domain. The forest's groups go with the one domain seen, or a domain that names one.
 */
function domainGroups(principals: { sid: string; name: string }[]): Account[] {
  const domains = new Map<string, { netbios: string; rids: Set<number> }>()
  for (const p of principals) {
    const m = /^(S-1-5-21-\d+-\d+-\d+)-(\d+)$/i.exec(p.sid)
    const netbios = p.name.includes('\\') ? p.name.slice(0, p.name.indexOf('\\')) : undefined
    if (!m || !netbios) continue
    const d = domains.get(m[1].toUpperCase()) ?? { netbios, rids: new Set<number>() }
    d.rids.add(Number(m[2]))
    domains.set(m[1].toUpperCase(), d)
  }
  return [...domains].flatMap(([domainSid, d]) => {
    const forest = domains.size === 1 || FOREST_RIDS.some(([rid]) => d.rids.has(rid))
    return [...DOMAIN_RIDS, ...(forest ? FOREST_RIDS : [])].map(([rid, name]) => ({
      sid: `${domainSid}-${rid}`,
      name: `${d.netbios}\\${name}`,
      from: 'Domain',
    }))
  })
}

const isSid = (v: unknown): v is string => typeof v === 'string' && /^S-1-\d+(-\d+)*$/i.test(v)

/**
 * Every account the texts name, by SID, each with where it was first seen; then the domain's
 * built-in groups and Windows' well-known accounts not among them.
 */
export function accountsIn(files: { name: string; text: string }[]): Account[] {
  const found = new Map<string, Account>()
  const permitted: { sid: string; name: string }[] = []
  const walk = (v: unknown, from: string) => {
    if (Array.isArray(v)) for (const x of v) walk(x, from)
    else if (v && typeof v === 'object') {
      const o = v as Record<string, unknown>
      if (isSid(o.sid) && typeof o.name === 'string' && o.name && !found.has(o.sid.toUpperCase()))
        found.set(o.sid.toUpperCase(), { sid: o.sid, name: o.name, from })
      for (const x of Object.values(o)) walk(x, from)
    }
  }
  const principals = (v: unknown) => {
    if (Array.isArray(v)) for (const x of v) principals(x)
    else if (v && typeof v === 'object') {
      const o = v as Record<string, unknown>
      if (isSid(o.sid) && typeof o.name === 'string') permitted.push({ sid: o.sid, name: o.name })
      for (const x of Object.values(o)) principals(x)
    }
  }
  for (const f of files)
    try {
      const doc = parse(f.text)
      walk(doc, f.name)
      principals(doc?.permissions)
    } catch {
      // A file that is not YAML names no accounts; the Problems view reports it.
    }
  const mine = [...found.values()].sort((a, b) => a.name.localeCompare(b.name))
  const others = [...domainGroups(permitted), ...WELL_KNOWN].filter((w) => !found.has(w.sid.toUpperCase()))
  return [...mine, ...others]
}

/** Accounts whose name or SID holds the text, names that start with it first. */
export function findAccounts(accounts: Account[], text: string, max = 8): Account[] {
  const q = text.trim().toLowerCase()
  if (!q) return accounts.slice(0, max)
  const short = (a: Account) => a.name.toLowerCase().split('\\').at(-1)!
  const starts = accounts.filter((a) => short(a).startsWith(q) || a.name.toLowerCase().startsWith(q))
  const holds = accounts.filter((a) => !starts.includes(a) && `${a.name} ${a.sid}`.toLowerCase().includes(q))
  return [...starts, ...holds].slice(0, max)
}
