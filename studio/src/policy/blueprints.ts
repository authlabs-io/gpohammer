// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// GPO blueprints (GPOHammer project decision 119): a GPO definition made to name no domain, with a
// header mapping each placeholder to the account, text or certificate it stands for. The Studio keeps
// them in the repo's blueprints/ folder, beside policy/, which plan and apply never read (D29).
// Exporting and importing one is GPOHammer's: both look accounts up in the domain, which a page in
// the browser cannot, so the Studio writes the command with this domain's values (D29, D59).
import { isMap, isScalar, parseDocument, stringify } from 'yaml'
import type { GpoBlueprint } from '@/generated/blueprint'
import type { BlueprintError } from './blueprint-check'
import type { SavedReport } from './report'
import type { WorkingMode } from './working-mode'

export const BLUEPRINTS = 'blueprints'

export type LoadedBlueprint = {
  name: string
  path: string
  blueprint: GpoBlueprint
  text: string
  /** What GPOHammer's reader refuses beyond the schema (R9); none when it reads. */
  refused?: BlueprintError[]
  /** Its settings report, `reports/blueprints/<name>.json` (R11), placeholders shown by name. */
  report?: SavedReport
  /** Why the saved report could not be read, when it exists but is not a report. */
  reportProblem?: string
}

export type PlaceholderKind = 'group' | 'user' | 'computer' | 'value' | 'cert'

export type Placeholder = {
  name: string
  kind: PlaceholderKind
  /** The header's value: an account name, a text, or a certificate file. */
  value: string
  /** What the placeholder is for, as the blueprint's author wrote it (R10). */
  description?: string
  /** Every place the body uses it: `usedAt` (R10), or an older export's comment beside a string entry. */
  usedAt: string[]
}

/** What each kind of placeholder stands for, in GPOHammer's words. */
export const KIND_LABEL: Record<PlaceholderKind, string> = {
  group: 'Group',
  user: 'User',
  computer: 'Computer',
  value: 'Text',
  cert: 'Certificate file',
}

const kindOf = (name: string) => (/^[a-z]+/.exec(name)?.[0] ?? 'value') as PlaceholderKind

/** The header's placeholders, in the order written. */
export function placeholdersOf(text: string): Placeholder[] {
  const header = parseDocument(text).get('placeholders', true)
  if (!isMap(header)) return []
  return header.items.flatMap((pair) => {
    if (!isScalar(pair.key)) return []
    const name = String(pair.key.value)
    const node = pair.value
    if (isMap(node)) {
      // { value, description, usedAt }, or a certificate's { file, thumbprint, description, usedAt }
      const o = node.toJSON() as { value?: unknown; file?: unknown; description?: unknown; usedAt?: unknown }
      return [
        {
          name,
          kind: kindOf(name),
          value: String(o.value ?? o.file ?? ''),
          ...(typeof o.description === 'string' ? { description: o.description } : {}),
          usedAt: Array.isArray(o.usedAt) ? o.usedAt.map(String) : [],
        },
      ]
    }
    const comment = isScalar(node) ? node.comment?.trim() : undefined
    return [
      { name, kind: kindOf(name), value: isScalar(node) ? String(node.value) : '', usedAt: comment ? [comment] : [] },
    ]
  })
}

/**
 * The blueprint with its header's values replaced, its comments and layout kept. The Studio uses it
 * only to check values against the blueprint schema; the file is never written (R7).
 */
export function fillBlueprint(text: string, values: Record<string, string>): string {
  const doc = parseDocument(text)
  for (const [name, value] of Object.entries(values)) {
    const node = doc.getIn(['placeholders', name], true)
    if (isScalar(node)) node.value = value
    else if (isMap(node)) node.set(node.has('file') ? 'file' : 'value', value)
  }
  return doc.toString({ lineWidth: 0, indentSeq: false, singleQuote: true })
}

/** A hint a redacted export writes (`<group>`, `<value>`, `<file>`), which import refuses left as it is. */
export const isHint = (value: string) => /^<[^<>]+>$/.test(value.trim())

/** A PowerShell single-quoted string. */
export const quote = (s: string) => `'${s.replace(/'/g, "''")}'`

export type ImportOptions = {
  /** The GPO's display name. */
  name: string
  /** Each placeholder's value as filled in; only those that differ from the header are passed. */
  values?: Record<string, string>
  noPermission?: boolean
  noWmiFilter?: boolean
}

/** The placeholders whose value as filled in differs from the header's (a certificate's file is never changed). */
const changedValues = (b: Pick<LoadedBlueprint, 'text'>, options: ImportOptions) =>
  placeholdersOf(b.text).filter(
    (p) => p.kind !== 'cert' && options.values?.[p.name] !== undefined && options.values[p.name] !== p.value,
  )

/**
 * Import-GpoBlueprint for a blueprint file as filled in the Studio, run from the root of the clone:
 * changed values go in -Placeholder (R7), so the blueprint file is never written. The repo form has
 * no -PlanOnly: it writes the GPO definition into the clone, where the diff and the PR's plan show it.
 */
export function importCommand(b: Pick<LoadedBlueprint, 'path' | 'text'>, options: ImportOptions): string {
  const changed = changedValues(b, options)
  const placeholder = changed.map((p) => `${p.name} = ${quote(options.values![p.name])}`).join('; ')
  return [
    'Import-GpoBlueprint -Path policy',
    `-GpoBlueprint ${quote(b.path)}`,
    `-Name ${quote(options.name)}`,
    ...(placeholder ? [`-Placeholder @{ ${placeholder} }`] : []),
    ...(options.noPermission ? ['-NoPermission'] : []),
    ...(options.noWmiFilter ? ['-NoWmiFilter'] : []),
  ].join(' ')
}

export type ExportOptions = { redact?: boolean; update?: boolean; noPermission?: boolean; noWmiFilter?: boolean }

/**
 * Export-GpoBlueprint for a GPO definition, run from the root of the clone. The blueprint goes to
 * blueprints/<definition>.yaml, export's default on the repo form (R12); -Update rewrites one an
 * earlier export wrote, keeping its placeholders' names and descriptions, and is refused with -Redact.
 */
export function exportCommand(definition: string, options: ExportOptions = {}) {
  return [
    'Export-GpoBlueprint -Path policy',
    `-Definition ${quote(definition)}`,
    ...(options.update ? ['-Update'] : []),
    ...(options.redact ? ['-Redact'] : []),
    ...(options.noPermission ? ['-NoPermission'] : []),
    ...(options.noWmiFilter ? ['-NoWmiFilter'] : []),
  ].join(' ')
}

/**
 * Where the Studio saves a request for the PR workflow to carry out (R8, GPOHammer decision 421):
 * `requests/` beside `policy/`, which plan, apply and validate never read.
 */
export const REQUESTS = 'requests'

/** A file name from a GPO's or definition's name: lower case, a hyphen for anything else. */
export const requestSlug = (name: string) =>
  name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '') || 'gpo'

/**
 * Why this folder offers the command alone, with no Save request, or undefined when a workflow
 * carries out a request (GPOHammer decision 576). Only the git workflows read `requests/`: in folder
 * mode the watcher applies `policy/` alone, and a mirror never writes the domain.
 */
export function noRequestWords(mode: WorkingMode | 'mirror' | undefined): string | undefined {
  if (mode === 'folder')
    return (
      'Run it in PowerShell 7 on a machine in the domain: in folder mode nothing reads a saved request, as the ' +
      'blueprint-requests workflow runs only in a git working mode.'
    )
  if (mode === 'mirror')
    return 'Run it in PowerShell 7 on a machine in the domain: a mirror folder has no workflow to read a saved request.'
  return undefined
}

/** The request file an import is saved as. */
export const importRequestPath = (name: string) => `${REQUESTS}/import-${requestSlug(name)}.yaml`
/** The request file an export is saved as. */
export const exportRequestPath = (definition: string) => `${REQUESTS}/export-${definition}.yaml`

/**
 * An import request (kind: gpo-blueprint-import): what importCommand runs, as a file the PR workflow
 * carries out with Import-GpoBlueprint -Request. Only values that differ from the header are written.
 */
export function importRequest(b: Pick<LoadedBlueprint, 'path' | 'text'>, options: ImportOptions): string {
  const changed = changedValues(b, options)
  return stringify({
    kind: 'gpo-blueprint-import',
    blueprint: b.path,
    name: options.name,
    ...(changed.length
      ? { placeholders: Object.fromEntries(changed.map((p) => [p.name, options.values![p.name]])) }
      : {}),
    ...(options.noPermission ? { noPermission: true } : {}),
    ...(options.noWmiFilter ? { noWmiFilter: true } : {}),
  })
}

/** An export request (kind: gpo-blueprint-export), carried out with Export-GpoBlueprint -Request. */
export function exportRequest(definition: string, options: ExportOptions = {}): string {
  return stringify({
    kind: 'gpo-blueprint-export',
    definition,
    ...(options.update ? { update: true } : {}),
    ...(options.redact ? { redact: true } : {}),
    ...(options.noPermission ? { noPermission: true } : {}),
    ...(options.noWmiFilter ? { noWmiFilter: true } : {}),
  })
}
