// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// A GPO blueprint's reader rules beyond its schema (R9, GPOHammer decision 420), checked as
// Get-GpoBlueprint checks them, with its words and positions, so the Studio says what validate and
// import would refuse before the admin runs them. Held to GPOHammer's own test vectors
// (tests/fixtures/blueprint-vectors/ in this repo). The rules, from GPOHammer's src/adapters/GpoBlueprint.ps1:
//   - a header name is a placeholder name: group, user, computer, value or cert, then two or more
//     digits (a reserved name such as domainDns is filled from the domain, never the header);
//   - every '${' in the body begins ${valueNN} or a reserved name;
//   - every placeholder the body (or a script file it names) uses has a header entry;
//   - every header entry is used;
//   - every script file the body names exists beside the blueprint.
import { isMap, isScalar, isSeq, LineCounter, parseDocument, type Node } from 'yaml'
import { checkBlueprint } from '@/lib/schemas'

export type BlueprintError = {
  /** The script file the error is in or about; undefined for the blueprint itself. */
  file?: string
  /** 1-based; null where the reader gives no position. */
  line: number | null
  column: number | null
  /** The JSON Pointer of a schema error; null for the reader's own rules. */
  path: string | null
  message: string
}

/** A script file beside the blueprint, by the name the blueprint gives it: its text, or undefined when missing. */
export type ScriptText = (name: string) => string | undefined

/**
 * A script folder beside the blueprint, by the name an entry's folder: gives it: every file in its
 * tree (relative path with `/`, to bytes), or undefined when the folder is missing. Links are not
 * seen: the browser's file access cannot see one (check 5.4 stays in the module).
 */
export type ScriptFolderTree = (folder: string) => ReadonlyMap<string, Uint8Array> | undefined

/** One folder: entry of a script event: its folder, its name:, and the event it is in. */
export type FolderEntry = { folder: string; name: string; event: string }

const NAME = /^(group|user|computer|value|cert)[0-9]{2,}$/
const RESERVED = ['domainNetBios', 'domainDns', 'domainDn']
const REFERENCE = new RegExp(`^\\$\\{(value[0-9]{2,}|${RESERVED.join('|')})\\}`)
const PRINCIPAL_KEYS = ['placeholder', 'domainRid', 'sid']
/** Where a malformed reference's text is cut, so a long value is not quoted whole. */
const SNIPPET = 30

type Segment = string[]
type Use = { name: string | null; segment: Segment; key: boolean; text?: string }

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v)

/** A path as the admin reads it: computer.policies[2], counting list items from 1. */
function location(content: unknown, segment: Segment): string {
  if (segment.length === 0) return 'the top level'
  let text = ''
  let value = content
  for (const name of segment) {
    if (Array.isArray(value)) {
      text += `[${Number(name) + 1}]`
      value = value[Number(name)]
    } else {
      text += (text ? '.' : '') + name
      value = isObject(value) ? value[name] : undefined
    }
  }
  return text
}

/** Every map holding one principal key alone: a principal slot, wherever the body holds one. */
function principalSlots(value: unknown, segment: Segment, out: Segment[]) {
  if (Array.isArray(value)) value.forEach((v, i) => principalSlots(v, [...segment, String(i)], out))
  else if (isObject(value)) {
    const keys = Object.keys(value)
    if (keys.length === 1 && PRINCIPAL_KEYS.includes(keys[0])) out.push(segment)
    else for (const k of keys) principalSlots(value[k], [...segment, k], out)
  }
}

/** Every string holding '${', map keys included. */
function strings(value: unknown, segment: Segment, out: { segment: Segment; key: boolean; text: string }[]) {
  if (Array.isArray(value)) value.forEach((v, i) => strings(v, [...segment, String(i)], out))
  else if (isObject(value))
    for (const [k, v] of Object.entries(value)) {
      if (k.includes('${')) out.push({ segment: [...segment, k], key: true, text: k })
      strings(v, [...segment, k], out)
    }
  else if (typeof value === 'string' && value.includes('${')) out.push({ segment, key: false, text: value })
}

/** Every placeholder the body names, or, for a '${' that begins no placeholder, the text that does not. */
function usesOf(content: Record<string, unknown>): Use[] {
  const uses: Use[] = []
  const slots: Segment[] = []
  principalSlots(content, [], slots)
  for (const slot of slots) {
    const principal = slot.reduce<unknown>((v, s) => (v as Record<string, unknown>)[s], content) as Record<
      string,
      unknown
    >
    if ('placeholder' in principal)
      uses.push({ name: String(principal.placeholder), segment: [...slot, 'placeholder'], key: false })
  }
  for (const side of ['computer', 'user']) {
    const certificates = isObject(content[side]) ? (content[side] as Record<string, unknown>).certificates : undefined
    if (Array.isArray(certificates))
      certificates.forEach((c, i) =>
        uses.push({
          name: String((c as Record<string, unknown>).placeholder),
          segment: [side, 'certificates', String(i), 'placeholder'],
          key: false,
        }),
      )
  }
  for (const [k, v] of Object.entries(content)) {
    if (k === 'placeholders') continue
    const found: { segment: Segment; key: boolean; text: string }[] = []
    strings(v, [k], found)
    for (const f of found) {
      let at = f.text.indexOf('${')
      while (at >= 0) {
        let rest = f.text.slice(at)
        const match = REFERENCE.exec(rest)
        if (match) {
          uses.push({ name: match[1], segment: f.segment, key: f.key })
          at += match[0].length
        } else {
          const close = rest.indexOf('}')
          if (close >= 0) rest = rest.slice(0, close + 1)
          if (rest.length > SNIPPET) rest = `${rest.slice(0, SNIPPET)}...`
          uses.push({ name: null, segment: f.segment, key: f.key, text: rest })
          at += 2
        }
        at = f.text.indexOf('${', at)
      }
    }
  }
  return uses
}

/** Each script file the body names, once each ignoring case, in the order written. */
export function scriptNames(content: Record<string, unknown>): string[] {
  const seen = new Set<string>()
  const names: string[] = []
  for (const side of ['computer', 'user']) {
    const scripts = isObject(content[side]) ? (content[side] as Record<string, unknown>).scripts : undefined
    if (!isObject(scripts)) continue
    for (const event of Object.values(scripts)) {
      if (!isObject(event)) continue
      for (const list of Object.values(event)) {
        if (!Array.isArray(list)) continue
        for (const entry of list)
          if (isObject(entry) && 'file' in entry && !seen.has(String(entry.file).toLowerCase())) {
            seen.add(String(entry.file).toLowerCase())
            names.push(String(entry.file))
          }
      }
    }
  }
  return names
}

/**
 * Each folder: entry the body names, in the order written. The body is read as parsed data, not
 * through a generated type, so an entry's folder: shows whatever the schema's types say.
 */
export function folderEntries(content: Record<string, unknown>): FolderEntry[] {
  const found: FolderEntry[] = []
  for (const side of ['computer', 'user']) {
    const scripts = isObject(content[side]) ? (content[side] as Record<string, unknown>).scripts : undefined
    if (!isObject(scripts)) continue
    for (const [event, parts] of Object.entries(scripts)) {
      if (!isObject(parts)) continue
      for (const list of Object.values(parts)) {
        if (!Array.isArray(list)) continue
        for (const entry of list)
          if (isObject(entry) && typeof entry.folder === 'string')
            found.push({ folder: entry.folder, name: String(entry.name ?? ''), event: `${side}.${event}` })
      }
    }
  }
  return found
}

/** True when a file holds a NUL byte and does not start with a UTF-16 byte order mark: it is binary. */
export function scriptBinary(bytes: Uint8Array): boolean {
  if (bytes.length >= 2 && ((bytes[0] === 0xff && bytes[1] === 0xfe) || (bytes[0] === 0xfe && bytes[1] === 0xff)))
    return false
  return bytes.includes(0)
}

/** A script file's text as GPOHammer reads it: UTF-16 after a UTF-16 BOM, else byte for byte. */
export function scriptText(bytes: Uint8Array): string {
  if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) return new TextDecoder('utf-16le').decode(bytes)
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) return new TextDecoder('utf-16be').decode(bytes)
  return Array.from(bytes, (b) => String.fromCharCode(b)).join('')
}

/**
 * What Get-GpoBlueprint refuses in a blueprint, every error, by line and column. Script files are
 * read through `script`; without it they are not checked. Script folders are read through `tree`,
 * with the same rule. An empty list: the blueprint reads.
 */
export function checkBlueprintRules(text: string, script?: ScriptText, tree?: ScriptFolderTree): BlueprintError[] {
  const lines = new LineCounter()
  const doc = parseDocument(text, { lineCounter: lines, uniqueKeys: true })
  const at = (offset: number) => {
    const p = lines.linePos(offset)
    return { line: p.line, column: p.col }
  }
  if (doc.errors.length > 0) {
    const e = doc.errors[0]
    return [{ ...at(e.pos[0]), path: null, message: e.message }]
  }
  const content: unknown = doc.toJS()
  const schema = checkBlueprint(content)
  if (!schema.ok)
    return schema.errors.map((e) => {
      const segment = e.instancePath.split('/').slice(1)
      const extra = (e.params as { additionalProperty?: string }).additionalProperty
      const path = extra === undefined ? e.instancePath : `${e.instancePath}/${extra}`
      return { ...position(extra === undefined ? segment : [...segment, extra], true), path, message: e.message ?? '' }
    })
  const body = content as Record<string, unknown>
  const header = isObject(body.placeholders) ? body.placeholders : {}

  /** Where a path's node starts: its key's, when `key` and the last segment is a map key. */
  function position(segment: Segment, key: boolean) {
    let node: unknown = doc.contents
    let keyNode: Node | null = null
    for (const name of segment) {
      let next: unknown = null
      keyNode = null
      if (isMap(node)) {
        const pair = node.items.find((p) => isScalar(p.key) && String(p.key.value) === name)
        if (pair) {
          keyNode = pair.key as Node
          next = pair.value
        }
      } else if (isSeq(node)) next = node.items[Number(name)] ?? null
      if (!next) break
      node = next
    }
    const mark = key && keyNode ? keyNode : (node as Node | null)
    return mark?.range ? at(mark.range[0]) : { line: null, column: null }
  }

  const errors: BlueprintError[] = []
  const used = new Set<string>()
  if (script)
    for (const name of scriptNames(body)) {
      const file = script(name)
      if (file === undefined) {
        errors.push({
          file: name,
          line: null,
          column: null,
          path: null,
          message: `script file '${name}', which the blueprint names, does not exist`,
        })
        continue
      }
      const pattern = new RegExp(REFERENCE.source.slice(1), 'g')
      for (const m of file.matchAll(pattern)) {
        if (RESERVED.includes(m[1])) continue
        used.add(m[1])
        if (!(m[1] in header)) {
          const start = file.lastIndexOf('\n', m.index - 1) + 1
          errors.push({
            file: name,
            line: file.slice(0, m.index).split('\n').length,
            column: m.index - start + 1,
            path: null,
            message: `placeholder '${m[1]}' has no entry in placeholders`,
          })
        }
      }
    }

  if (tree) {
    const entries = folderEntries(body)
    const firstPart = (name: string) => name.split(/[\\/]/)[0].toLowerCase()
    const own = (message: string, folder: string): BlueprintError => ({
      file: folder,
      line: null,
      column: null,
      path: null,
      message,
    })
    // In one event, two entries sharing a first part of name: must share a folder: (a GPO folder has one source).
    const sources = new Map<string, string>()
    for (const e of entries) {
      const key = `${e.event}|${firstPart(e.name)}`
      const held = sources.get(key)
      if (held === undefined) sources.set(key, e.folder)
      else if (held.toLowerCase() !== e.folder.toLowerCase())
        errors.push(
          own(
            `${e.event}: script '${e.name}' and another entry in the event name the folder '${firstPart(e.name)}' from different folders ('${held}', '${e.folder}'); a GPO folder has one source`,
            e.folder,
          ),
        )
    }
    const seen = new Set<string>()
    for (const e of entries) {
      const files = tree(e.folder)
      if (files === undefined) {
        if (!seen.has(`m|${e.folder.toLowerCase()}`)) {
          seen.add(`m|${e.folder.toLowerCase()}`)
          errors.push(own(`script folder '${e.folder}', which the blueprint names, does not exist`, e.folder))
        }
        continue
      }
      const parts = e.name.split(/[\\/]/)
      const rest = parts.slice(1).join('/').toLowerCase()
      if (parts.length < 2 || ![...files.keys()].some((p) => p.replace(/\\/g, '/').toLowerCase() === rest))
        errors.push(
          own(
            `script '${e.name}' names no file in the script folder '${e.folder}', which the blueprint names`,
            e.folder,
          ),
        )
      if (seen.has(`t|${e.folder.toLowerCase()}`)) continue
      seen.add(`t|${e.folder.toLowerCase()}`)
      // Each text file's placeholders are uses; a binary is not read (decision 628 item 5).
      for (const [path, bytes] of files) {
        if (scriptBinary(bytes)) continue
        const file = scriptText(bytes)
        for (const m of file.matchAll(new RegExp(REFERENCE.source.slice(1), 'g'))) {
          if (RESERVED.includes(m[1])) continue
          used.add(m[1])
          if (!(m[1] in header)) {
            const start = file.lastIndexOf('\n', m.index - 1) + 1
            errors.push({
              file: `${e.folder}/${path}`,
              line: file.slice(0, m.index).split('\n').length,
              column: m.index - start + 1,
              path: null,
              message: `placeholder '${m[1]}' has no entry in placeholders`,
            })
          }
        }
      }
    }
  }

  const found: { segment: Segment; key: boolean; message: string }[] = []
  for (const use of usesOf(body)) {
    const where = location(body, use.segment)
    if (use.name === null)
      found.push({
        ...use,
        message: `${where}: '${use.text}' is not a placeholder; one inside a value is written \${valueNN}, such as \${value01}, or is \${domainNetBios}, \${domainDns} or \${domainDn}`,
      })
    else if (!RESERVED.includes(use.name)) {
      used.add(use.name)
      if (!(use.name in header))
        found.push({ ...use, message: `${where}: placeholder '${use.name}' has no entry in placeholders` })
    }
  }
  for (const name of Object.keys(header)) {
    const segment = ['placeholders', name]
    const where = location(body, segment)
    if (!NAME.test(name))
      found.push({
        segment,
        key: true,
        message: `${where}: '${name}' is not a placeholder name: group, user, computer, value or cert, then two or more digits, such as group01`,
      })
    else if (!used.has(name))
      found.push({ segment, key: true, message: `${where}: placeholder '${name}' is used nowhere in the body` })
  }
  for (const f of found) errors.push({ ...position(f.segment, f.key), path: null, message: f.message })

  // As the refusal lists them: by line and column, an error with no position first.
  return errors
    .map((e, i) => ({ e, i }))
    .sort((a, b) => (a.e.line ?? 0) - (b.e.line ?? 0) || (a.e.column ?? 0) - (b.e.column ?? 0) || a.i - b.i)
    .map(({ e }) => e)
}
