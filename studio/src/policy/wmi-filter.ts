// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// New, Edit and Copy of a WMI filter (decisions 473, 474, 476): a WMI filter definition with its
// queries as a list, in the order GPMC keeps them. Apply creates or changes the filter in the domain
// and binds it; the Studio only writes the file.
import { parse, parseDocument, stringify } from 'yaml'
import { checkDeclaration } from '@/lib/schemas'
import { WRITE } from './edit'
import { DEFINITION_NAME } from './new-gpo'
import type { LoadedWmiFilter, Policy } from './load'
import type { TextCheck } from './save'

/** GPMC's namespace for a new query. */
export const DEFAULT_NAMESPACE = 'root\\CIMv2'

// GPOHammer's codec checks a namespace, not its schema (src/codecs/WmiFilter.ps1, `WmiFilterNamespacePattern`).
const NAME = '[A-Za-z](?:[A-Za-z0-9]|_+[A-Za-z0-9])*'
const NAMESPACE = new RegExp(`^${NAME}(?:\\\\${NAME})*$`)

export type WmiQuery = { namespace: string; query: string }
export type WmiFilterFields = { name: string; description: string; queries: WmiQuery[] }

/** The filter's file: its fields in GPOHammer's order. */
export const newWmiFilterText = (f: WmiFilterFields): string =>
  stringify(
    {
      kind: 'wmi-filter',
      name: f.name,
      description: f.description,
      queries: f.queries.map((q) => ({ namespace: q.namespace, query: q.query })),
    },
    WRITE,
  )

/** A declared filter's fields, to edit or copy (decision 476). */
export const fieldsOf = (w: LoadedWmiFilter): WmiFilterFields => ({
  name: w.filter.name,
  description: w.filter.description ?? '',
  queries: w.filter.queries.map((q) => ({ namespace: q.namespace, query: q.query })),
})

/** A copy's name, as GPMC's paste names it: "Copy of <name>", then " (2)" and on while it is taken. */
export function copyName(policy: Policy, name: string): string {
  const taken = new Set(policy.wmiFilters.map((w) => w.filter.name.toLowerCase()))
  const base = `Copy of ${name}`
  let candidate = base
  for (let n = 2; taken.has(candidate.toLowerCase()); n++) candidate = `${base} (${n})`
  return candidate
}

/** The filter's file with these fields, changed in place: anything else written in it stays. */
export function editWmiFilterText(text: string, f: WmiFilterFields): string {
  const doc = parseDocument(text)
  doc.set('name', f.name)
  doc.set('description', f.description)
  doc.set('queries', doc.createNode(f.queries.map((q) => ({ namespace: q.namespace, query: q.query }))))
  return doc.toString(WRITE)
}

/** A file's text as GPOHammer would read it: a WMI filter definition that passes the schema. */
export const checkWmiFilterText: TextCheck = (text) => {
  let data: unknown
  try {
    data = parse(text)
  } catch (e) {
    return { ok: false, message: `This is not valid YAML: ${(e as Error).message}` }
  }
  const checked = checkDeclaration(data)
  if (!checked.ok) {
    const first = checked.errors[0]
    const where = first?.instancePath.replace(/^\//, '') || 'The filter'
    return { ok: false, message: `This does not pass GPOHammer's schema: ${where} ${first?.message ?? ''}`.trim() }
  }
  if (checked.value.kind !== 'wmi-filter')
    return { ok: false, message: `This is a ${checked.value.kind}, not a wmi-filter.` }
  return { ok: true }
}

/**
 * The WMI filters a GPO can be given (decision 473), by name, with the definition name where two
 * share a name; a filter the draft names but no definition declares stays, under its definition name.
 */
export function filterChoices(policy: Policy, current?: string): { definition: string; label: string }[] {
  const choices = policy.wmiFilters.map((w) => {
    const twin = policy.wmiFilters.some((o) => o !== w && o.filter.name.toLowerCase() === w.filter.name.toLowerCase())
    return { definition: w.definition, label: twin ? `${w.filter.name} (${w.definition})` : w.filter.name }
  })
  if (current && !choices.some((c) => c.definition === current))
    choices.push({ definition: current, label: `${current} (not declared)` })
  // By name, then definition name, so two filters sharing a name keep a fixed order.
  const key = (c: { definition: string; label: string }) => [
    c.label.replace(/ \(.*\)$/, '').toLowerCase(),
    c.definition,
  ]
  return choices.sort((a, b) => {
    const [x, y] = [key(a), key(b)]
    return x[0] === y[0] ? (x[1] < y[1] ? -1 : 1) : x[0].localeCompare(y[0])
  })
}

/** Why one query cannot be written, or [] when it can. */
function queryProblems(q: WmiQuery): string[] {
  const problems: string[] = []
  if (!NAMESPACE.test(q.namespace))
    problems.push(`“${q.namespace}” is not names joined by \\, each a letter then letters, digits or _.`)
  if (!q.query.trim()) problems.push('Give it a query.')
  // GPOHammer reads a query by its length in characters, measured only for printable ASCII.
  if (/[^\x20-\x7E]/.test(q.namespace + q.query)) problems.push('It can hold only printable ASCII characters.')
  return problems
}

/**
 * Why a filter cannot be written with these fields, or [] when it can. `editing` is the definition
 * name of the filter being edited (decision 476): its own name and file are not a clash.
 */
export function newWmiFilterProblems(
  policy: Policy,
  f: WmiFilterFields,
  definition: string,
  editing?: string,
): string[] {
  const problems: string[] = []
  const others = policy.wmiFilters.filter((w) => w.definition !== editing)
  const name = f.name.trim()
  if (!name) problems.push('Give the filter a name.')
  else if (name !== f.name) problems.push('The name cannot start or end with a space.')
  else {
    const same = others.find((w) => w.filter.name.toLowerCase() === name.toLowerCase())
    if (same) problems.push(`A WMI filter named “${same.filter.name}” exists (${same.definition}).`)
  }
  if (!DEFINITION_NAME.test(definition))
    problems.push('The definition name is 1 to 64 lower-case letters, digits and hyphens.')
  else if (others.some((w) => w.definition === definition))
    problems.push(`policy/wmi-filters/${definition}.yaml exists.`)
  if (f.queries.length === 0) problems.push('Add a query.')
  f.queries.forEach((q, i) => {
    const at = f.queries.length > 1 ? `Query ${i + 1}: ` : 'The query: '
    for (const p of queryProblems(q)) problems.push(at + p)
  })
  if (problems.length) return problems
  const checked = checkWmiFilterText(newWmiFilterText(f))
  return checked.ok ? [] : [checked.message]
}
