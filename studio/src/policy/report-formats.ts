// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// The settings report's formats (R18, GPOHammer decisions 364, 368 and 429), for the rows the Studio
// lays out itself: a duration in words, a firewall rule's addresses and ICMP types as GPMC's scope and
// ICMP settings read them, an SDDL as GPMC's permission tables, and a certificate file's details. The
// words are the settings catalog's `report` section; the rules follow GPOHammer's
// src/engine/SettingsReport.ps1 held to tests/fixtures/format-vectors/.
import type { SettingsCatalog } from '@/generated/settings-catalog'

type Words = Record<string, string | undefined>
type Mask = { word: string; mask: string }
/** One kind's permission words: a service's, a registry key's or a file's. */
export type PermissionKind = {
  owner?: boolean
  inheritance?: boolean
  generic: Words
  groups: Mask[]
  rights: Mask[]
  applyTo?: Words
}
/** The catalog's report section, with the two parts its schema leaves open (`{}`) given their shape. */
export type ReportDefaults = Omit<SettingsCatalog['report'], 'icmpTypes' | 'permissions'> & {
  icmpTypes?: { word: string; icmpv4?: number; icmpv6?: number }[]
  permissions?: {
    types: Words
    audit: Words
    ignored: string
    labels: Words
    kinds: Record<string, PermissionKind | undefined>
  }
  certificate?: {
    names: Words
    issuedTo?: string
    issuedBy?: string
    expires?: string
    purposes?: string
    all?: string
  }
}

/** How GPOHammer joins the parts of one value. */
export const JOIN = ', '

// ---- Duration (decision 364) ----

const DURATION = /^P(?=\d|T\d)(?:(\d+)D)?(?:T(?=\d)(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$/

/** An ISO 8601 duration in GPMC's words: Immediately for none, else '1 hour 30 minutes'; undefined when not one. */
export function durationWords(value: string): string | undefined {
  const found = DURATION.exec(value)
  if (!found) return undefined
  const parts = ['day', 'hour', 'minute', 'second'].flatMap((unit, i) => {
    const n = Number(found[i + 1] ?? 0)
    return n === 0 ? [] : [n === 1 ? `1 ${unit}` : `${n} ${unit}s`]
  })
  return parts.length ? parts.join(' ') : 'Immediately'
}

// ---- Addresses (decision 368) ----

/**
 * A firewall rule's addresses as GPMC's scope reads them: IPv4 literals as declared (a subnet's prefix
 * as its mask), then IPv6; and the keywords of the first family of sets holding one, in the catalog's
 * order and the entry's words, before the literals for the first family and after them for a later.
 */
export function addressWords(report: ReportDefaults, addresses: unknown[], values: Words = {}): string {
  const sets = report.addressSets ?? []
  const setWords = sets.map((s) => s.word)
  const families = [...new Set(sets.map((s) => s.family))]
  let keywords: string[] = []
  let first = false
  for (const family of families) {
    const held = sets.filter((s) => s.family === family && addresses.includes(s.word))
    if (held.length) {
      keywords = held.map((s) => values[s.word] ?? s.word)
      first = family === families[0]
      break
    }
  }
  const literals = addresses.filter((a) => !setWords.includes(a as string)).map(String)
  const shown = [
    ...literals
      .filter((a) => !a.includes(':'))
      .map((a) => {
        const subnet = /^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/.exec(a)
        if (!subnet) return a
        const length = Number(subnet[2])
        const mask = [0, 1, 2, 3].map((at) => 256 - 2 ** (8 - Math.min(8, Math.max(0, length - 8 * at))))
        return `${subnet[1]}/${mask.join('.')}`
      }),
    ...literals.filter((a) => a.includes(':')),
  ]
  return (first ? [...keywords, ...shown] : [...shown, ...keywords]).join(JOIN)
}

// ---- ICMP types (decision 368) ----

/**
 * A rule's ICMP types as GPMC lists them: the named types by number for the rule's protocol, in
 * ascending order, then the rest as declared, each 'type 8:code any'. Undefined when the protocol is
 * neither ICMP, where GPOHammer reads them otherwise.
 */
export function icmpWords(report: ReportDefaults, types: unknown[], protocol: unknown): string | undefined {
  const p = String(protocol)
  const family = p === 'icmpv4' || p === '1' ? 'icmpv4' : p === 'icmpv6' || p === '58' ? 'icmpv6' : undefined
  if (!family) return undefined
  const named = new Set<number>()
  const custom: string[] = []
  for (const one of types) {
    const known =
      typeof one === 'string' ? report.icmpTypes?.find((t) => t.word === one && t[family] !== undefined) : undefined
    if (known) named.add(known[family]!)
    else if (one && typeof one === 'object') {
      const o = one as { type?: unknown; code?: unknown }
      custom.push(`type ${String(o.type)}:code ${String(o.code)}`)
    } else custom.push(String(one))
  }
  return [...[...named].sort((a, b) => a - b).map((n) => `type ${n}:code any`), ...custom].join(JOIN)
}

// ---- Permissions (decision 368) ----

/** The names a permission table gives a trustee: the catalog's built-in accounts, then each {sid, name} pair the definition states. */
export type Trustees = { names: Map<string, string>; domain: string }

const DOMAIN_SID = /^(S-1-5-21-\d+-\d+-\d+)-\d+$/i

export function trusteesOf(report: ReportDefaults, content: unknown): Trustees {
  const names = new Map<string, string>()
  const domains = new Set<string>()
  for (const [sid, name] of Object.entries(report.accounts ?? {})) if (name) names.set(sid.toUpperCase(), name)
  const pending: unknown[] = [content]
  while (pending.length) {
    const held = pending.pop()
    if (Array.isArray(held)) pending.push(...held)
    else if (held && typeof held === 'object') {
      const o = held as Record<string, unknown>
      if (typeof o.sid === 'string' && typeof o.name === 'string') {
        names.set(o.sid.toUpperCase(), o.name)
        const d = DOMAIN_SID.exec(o.sid)
        if (d) domains.add(d[1].toUpperCase())
      }
      pending.push(...Object.values(o))
    }
  }
  return { names, domain: domains.size === 1 ? [...domains][0] : '' }
}

type Trustee = { trustee: string; sid?: string; domainRid?: string }
type Entry = Trustee & { type: string; flag: string[]; flagValue: number; mask: number }
type Acl = { flag: string[]; entry: Entry[] }
type Descriptor = { owner?: Trustee; dacl?: Acl; sacl?: Acl }

const u = (n: number) => n >>> 0
const hex = (text: string | undefined) => (text ? u(parseInt(text.slice(2), 16)) : 0)
const SID = /^S-1-\d+(-\d+)+$/
const codes = (text: string) => text.match(/../g) ?? []

/** An SDDL text read as GPOHammer's codec reads it; undefined where the codec refuses it (validate says why). */
export function readSddl(report: ReportDefaults, text: string): Descriptor | undefined {
  const data = report.sddl
  if (!data) return undefined
  const trustee = (t: string): Trustee | undefined => {
    if (SID.test(t)) return { trustee: t, sid: t.toUpperCase() }
    if (data.aliases[t]) return { trustee: t, sid: data.aliases[t] }
    if (data.domainAliases[t]) return { trustee: t, domainRid: data.domainAliases[t] }
    if ([...data.rootAliases, ...data.machineAliases].includes(t)) return { trustee: t }
    return undefined
  }
  const out: Descriptor = {}
  let at = 0
  let last = -1
  while (at < text.length) {
    const section = /^([OGDS]):/.exec(text.slice(at))
    if (!section) return undefined
    const index = 'OGDS'.indexOf(section[1])
    if (index <= last) return undefined
    last = index
    at += 2
    const rest = text.slice(at)
    if (section[1] === 'O' || section[1] === 'G') {
      const who = /^(S-1-[0-9]+(?:-[0-9]+)*|[A-Z]{2})/.exec(rest)
      const t = who && trustee(who[0])
      if (!t) return undefined
      if (section[1] === 'O') out.owner = t
      at += who[0].length
      continue
    }
    const flags = /^(?:P|AR|AI)*/.exec(rest)![0]
    const acl: Acl = { flag: flags.match(/P|AR|AI/g) ?? [], entry: [] }
    at += flags.length
    while (text[at] === '(') {
      const m = /^\(([^()]*)\)/.exec(text.slice(at))
      if (!m) return undefined
      const f = m[1].split(';')
      if (f.length !== 6) return undefined
      const flag = codes(f[1])
      if (f[1].length % 2 || flag.some((c) => data.entryFlags[c] === undefined)) return undefined
      let mask = 0
      if (/^0x[0-9A-Fa-f]{1,8}$/.test(f[2])) mask = hex(f[2])
      else {
        if (!f[2] || f[2].length % 2) return undefined
        for (const c of codes(f[2])) {
          if (!data.rights[c]) return undefined
          mask = u(mask | hex(data.rights[c]))
        }
      }
      const t = trustee(f[5])
      if (!t) return undefined
      const flagValue = flag.reduce((v, c) => v | (data.entryFlags[c] ?? 0), 0)
      acl.entry.push({ ...t, type: f[0], flag, flagValue, mask })
      at += m[0].length
    }
    if (section[1] === 'D') out.dacl = acl
    else if (section[1] === 'S') out.sacl = acl
  }
  return out
}

/** A trustee's name: by its SID where it has one, a domain alias's against the definition's domain, else as written. */
function trusteeName(trustees: Trustees, t: Trustee) {
  const sid = t.sid ?? (t.domainRid && trustees.domain ? `${trustees.domain}-${t.domainRid}` : undefined)
  return (sid && trustees.names.get(sid.toUpperCase())) ?? t.trustee
}

/**
 * An access mask in GPMC's words, one line each: the permission groups it holds (a group whose bits are
 * all held and none taken by a group before it), then the single rights no group took, in the kind's
 * order. Generic rights read as the kind's; the bits GPMC never shows are left out of each group.
 */
export function rightsWords(report: ReportDefaults, kind: PermissionKind, mask: number): string[] {
  const keep = u(~hex(report.permissions?.ignored))
  let held = u(mask)
  for (const [letter, generic] of Object.entries(kind.generic)) {
    const bit = hex(report.sddl?.rights[letter])
    if (u(held & bit)) held = u(u(held ^ bit) | hex(generic))
  }
  let picked = 0
  const groups: string[] = []
  for (const g of kind.groups) {
    const bits = u(hex(g.mask) & keep)
    if (u(held & bits) === bits && u(picked & bits) === 0) {
      picked = u(picked | bits)
      groups.push(g.word)
    }
  }
  let rest = u(held & ~picked)
  const rights: string[] = []
  for (const r of kind.rights) {
    const bits = hex(r.mask)
    if (u(rest & bits) === bits) {
      rest = u(rest & ~bits)
      rights.push(r.word)
    }
  }
  return [...(groups.length ? [groups.join(JOIN)] : []), ...(rights.length ? [rights.join(JOIN)] : [])]
}

/** One row of a permission table, under the item's heading and a table's. */
export type PermissionRow = { heading: string[]; label: string; display: string }

/**
 * An SDDL as GPMC's permission tables: the owner (files and keys), then each list's entries under
 * Permissions and Auditing, labelled by type and trustee, a row per line of rights with where it
 * applies, and, for files and keys, whether the list inherits. Undefined when it cannot be read.
 */
export function permissionRows(
  report: ReportDefaults,
  trustees: Trustees,
  kindName: string,
  text: string,
): PermissionRow[] | undefined {
  const words = report.permissions
  const kind = words?.kinds[kindName]
  const descriptor = readSddl(report, text)
  if (!words || !kind || !descriptor) return undefined
  const rows: PermissionRow[] = []
  if (kind.owner)
    rows.push({
      heading: [],
      label: words.labels.owner ?? 'Owner',
      display: descriptor.owner ? trusteeName(trustees, descriptor.owner) : '',
    })
  const lists = [
    [descriptor.dacl, 'permissions', 'inheritPermissions'],
    [descriptor.sacl, 'auditing', 'inheritAuditing'],
  ] as const
  for (const [acl, table, inherit] of lists) {
    if (!acl) continue
    const heading = [words.labels[table] ?? table]
    const shown = new Set<string>()
    for (const e of acl.entry) {
      const name = trusteeName(trustees, e)
      const seen = `${e.type} ${e.flagValue} ${e.mask} ${name}`.toLowerCase()
      if (shown.has(seen)) continue
      shown.add(seen)
      const audit = ['SA', 'FA'].filter((c) => e.flag.includes(c)).join('')
      const type = e.type === 'AU' ? (words.audit[audit] ?? e.type) : (words.types[e.type] ?? e.type)
      let applyTo = ''
      if (kind.applyTo) {
        const scope = ['OI', 'CI', 'IO'].filter((c) => e.flag.includes(c)).join('') || 'none'
        applyTo = kind.applyTo[scope] ?? e.flag.join('')
      }
      for (const line of rightsWords(report, kind, e.mask))
        rows.push({ heading, label: `${type} ${name}`, display: applyTo ? `${line} (${applyTo})` : line })
    }
    if (kind.inheritance)
      rows.push({
        heading,
        label: words.labels[inherit] ?? inherit,
        display: (acl.flag.includes('P') ? words.labels.protected : words.labels.inherited) ?? '',
      })
  }
  return rows
}

// ---- Certificates (decision 368) ----

/** A certificate's details as GPMC shows them, by the catalog's labels: issued to and by, expiry, purposes. */
export type CertificateDetail = { label: string; value: string }

type Tlv = { tag: number; start: number; end: number; next: number }

function tlv(b: Uint8Array, at: number): Tlv {
  const tag = b[at]
  let len = b[at + 1]
  let start = at + 2
  if (len & 0x80) {
    const n = len & 0x7f
    if (n === 0 || n > 4) throw new Error('length')
    len = 0
    for (let i = 0; i < n; i++) len = len * 256 + b[start + i]
    start += n
  }
  if (tag === undefined || start + len > b.length) throw new Error('short')
  return { tag, start, end: start + len, next: start + len }
}

/** The TLVs directly inside one. */
function children(b: Uint8Array, t: Tlv): Tlv[] {
  const out: Tlv[] = []
  for (let at = t.start; at < t.end;) {
    const c = tlv(b, at)
    out.push(c)
    at = c.next
  }
  return out
}

function oid(b: Uint8Array, t: Tlv): string {
  const parts: number[] = []
  let v = 0
  for (let i = t.start; i < t.end; i++) {
    v = v * 128 + (b[i] & 0x7f)
    if (!(b[i] & 0x80)) {
      if (parts.length === 0) parts.push(v < 80 ? Math.floor(v / 40) : 2, v < 80 ? v % 40 : v - 80)
      else parts.push(v)
      v = 0
    }
  }
  return parts.join('.')
}

function text(b: Uint8Array, t: Tlv): string {
  const bytes = b.subarray(t.start, t.end)
  if (t.tag === 0x1e) return new TextDecoder('utf-16be').decode(bytes)
  if (t.tag === 0x14) return String.fromCharCode(...bytes)
  return new TextDecoder('utf-8').decode(bytes)
}

/** A name's simple form, as Windows gives it: its first CN, else OU, else O, else e-mail address. */
function simpleName(b: Uint8Array, name: Tlv): string {
  const attrs = children(b, name).flatMap((set) => children(b, set).map((seq) => children(b, seq)))
  for (const type of ['2.5.4.3', '2.5.4.11', '2.5.4.10', '1.2.840.113549.1.9.1']) {
    const found = attrs.find(([o]) => oid(b, o) === type)
    if (found) return text(b, found[1])
  }
  return ''
}

function time(b: Uint8Array, t: Tlv): string {
  const s = text(b, t).replace(/Z$/, '')
  const full = t.tag === 0x17 ? (Number(s.slice(0, 2)) >= 50 ? '19' : '20') + s : s
  const [y, mo, d, h, mi, se] = [0, 4, 6, 8, 10, 12].map((i, n) => full.slice(i, i + (n === 0 ? 4 : 2)))
  return `${y}-${mo}-${d} ${h}:${mi}:${se || '00'} UTC`
}

/** A file's DER bytes: PEM armour taken off where it has it. */
function der(bytes: Uint8Array): Uint8Array {
  const head = new TextDecoder('latin1').decode(bytes.subarray(0, 64))
  if (!head.includes('-----BEGIN')) return bytes
  const body = new TextDecoder('latin1')
    .decode(bytes)
    .replace(/-----(BEGIN|END)[^-]*-----/g, '')
    .replace(/\s+/g, '')
  return Uint8Array.from(atob(body), (c) => c.charCodeAt(0))
}

/**
 * A certificate file's details, as GPOHammer reports them after its name: the simple names it is issued
 * to and by, its expiry in UTC, and its intended purposes by name, an unnamed OID as itself, or <All>
 * without the extension. Undefined when the bytes are not one certificate (validate refuses the file).
 */
export function certificateDetails(report: ReportDefaults, bytes: Uint8Array): CertificateDetail[] | undefined {
  const words = report.certificate
  if (!words) return undefined
  try {
    const b = der(bytes)
    const tbs = children(b, children(b, tlv(b, 0))[0])
    const fields = tbs[0].tag === 0xa0 ? tbs.slice(1) : tbs
    const [, , issuer, validity, subject] = fields
    const notAfter = children(b, validity)[1]
    const extensions = fields.find((f) => f.tag === 0xa3)
    let purposes: string[] = []
    if (extensions)
      for (const ext of children(b, children(b, extensions)[0])) {
        const parts = children(b, ext)
        if (oid(b, parts[0]) !== '2.5.29.37') continue
        const value = parts[parts.length - 1]
        const list = tlv(b, value.start)
        purposes = children(b, list).map((o) => {
          const id = oid(b, o)
          return words.names[id] ?? id
        })
      }
    return [
      { label: words.issuedTo ?? 'Issued To', value: simpleName(b, subject) },
      { label: words.issuedBy ?? 'Issued By', value: simpleName(b, issuer) },
      { label: words.expires ?? 'Expiration Date', value: time(b, notAfter) },
      {
        label: words.purposes ?? 'Intended Purposes',
        value: purposes.length ? purposes.join(JOIN) : (words.all ?? '<All>'),
      },
    ]
  } catch {
    return undefined
  }
}
