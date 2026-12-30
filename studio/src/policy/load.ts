// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// Reads a policy repo through a PolicySource: every definition, link order and WMI filter, checked
// against GPOHammer's schema; the bindings; and each GPO's saved report, checked for freshness.
// A file that fails is a problem to show, with its errors, never one to hide (D12).
import type { ErrorObject } from 'ajv'
import { sha256 as nobleSha256 } from '@noble/hashes/sha2.js'
import { bytesToHex } from '@noble/hashes/utils.js'
import { parse } from 'yaml'
import type { Declaration, GpoDefinition, LinkOrder, WmiFilterDefinition } from '@/generated/declaration'
import { catalogVersion } from '@/generated/versions'
import { checkBindings, checkBlueprint, checkDeclaration, checkScopesFile, checkTeamsFile } from '@/lib/schemas'
import { checkBlueprintRules, folderEntries, scriptNames, scriptText } from './blueprint-check'
import { BLUEPRINTS, type LoadedBlueprint } from './blueprints'
import { readReport, type SavedReport } from './report'
import { scopeTree, type ScopeNode } from './scopes'
import { decode, readTree, type PolicySource } from './source'
import { readLastApply, readSettings, workingModeProblems, type Read } from './working-mode'
import type { LastApply } from '@/generated/last-apply'
import type { Scope } from '@/generated/scopes'
import type { SettingsFile } from '@/generated/settings'
import type { TeamsFile } from '@/generated/teams'

export type Problem = { path: string; message: string; errors?: ErrorObject[] }

export type LoadedGpo = {
  definition: string
  path: string
  gpo: GpoDefinition
  /** The file as written, for when there is no current report to show. */
  text: string
  sha256: string
  /** The GUID from bindings.yaml; none until apply has created the GPO. */
  guid?: string
  report?: SavedReport
  /** Why the saved report could not be read, when it exists but is not a report. */
  reportProblem?: string
}
export type LoadedLinkOrder = {
  path: string
  order: LinkOrder
  /** The text shown: the file, or its draft (D44). */
  text: string
  /** The file as read; null for a scope whose file a draft makes. */
  read: string | null
}
export type LoadedWmiFilter = {
  definition: string
  path: string
  filter: WmiFilterDefinition
  guid?: string
  /** The file as read, which Edit changes in place (decision 476). */
  text: string
}

export type Policy = {
  source: string
  gpos: LoadedGpo[]
  linkOrders: LoadedLinkOrder[]
  wmiFilters: LoadedWmiFilter[]
  /** The GPO blueprints in blueprints/, beside policy/ (D29). */
  blueprints: LoadedBlueprint[]
  scopes: ScopeNode<LoadedLinkOrder>[]
  /** policy/scopes.yaml's scopes (R4); undefined when there is no usable file. */
  recordedScopes?: Scope[]
  /** policy/teams.yaml (GPOHammer decision 512); undefined when there is no usable file. */
  teams?: TeamsFile
  /** policy/gpohammer.yaml: the working mode (R15, D55). */
  settings: Read<SettingsFile>
  /** policy/last-apply.json as it was when the folder was read; the status chip reads it again. */
  lastApply: Read<LastApply>
  problems: Problem[]
  /** No policy/ folder here: probably not the root of a clone. */
  empty: boolean
}

const YAML = /\.ya?ml$/i

/**
 * A file's SHA-256, in hex. Computed in script, not by crypto.subtle, which browsers give only to
 * HTTPS and localhost pages: the dev server is also opened by its network address (D30).
 */
export async function sha256(bytes: Uint8Array): Promise<string> {
  return bytesToHex(nobleSha256(bytes))
}

/** Ajv's errors as lines to read: the unknown key named, and the if/then echo of another error left out. */
export const describeErrors = (errors: ErrorObject[]) =>
  errors
    .filter((e) => e.keyword !== 'if')
    .map((e) => {
      const at = e.instancePath || '/'
      if (e.keyword === 'additionalProperties')
        return `${at}: "${(e.params as { additionalProperty: string }).additionalProperty}" is not a key here`
      return `${at} ${e.message ?? 'is not valid'}`
    })

export async function loadPolicy(source: PolicySource): Promise<Policy> {
  const problems: Problem[] = []

  /** Reads and parses a YAML file; a problem and undefined when it cannot. */
  async function yamlAt(path: string): Promise<{ bytes: Uint8Array; data: unknown } | undefined> {
    const bytes = await source.read(path)
    if (!bytes) return undefined
    try {
      return { bytes, data: parse(decode(bytes)) }
    } catch (e) {
      problems.push({ path, message: `This file is not valid YAML: ${(e as Error).message}` })
      return undefined
    }
  }

  /** A saved settings report, checked against the file it is for; nothing when there is none. */
  async function savedReport(
    path: string,
    hash: string,
    what: string,
  ): Promise<{ report?: SavedReport; reportProblem?: string }> {
    const bytes = await source.read(path)
    if (!bytes) return {}
    let json: unknown
    try {
      json = JSON.parse(decode(bytes))
    } catch {
      return { reportProblem: 'The saved report is not valid JSON.' }
    }
    const report = readReport(json, hash, catalogVersion, what)
    return typeof report === 'string' ? { reportProblem: report } : { report }
  }

  /** The declarations in a folder of policy/ that are of one kind. */
  async function declarations<K extends 'gpo' | 'wmi-filter' | 'link-order'>(dir: string, kind: K) {
    const found: { path: string; name: string; bytes: Uint8Array; data: Declaration }[] = []
    for (const file of (await source.list(dir)).filter((f) => YAML.test(f))) {
      const path = `${dir}/${file}`
      const read = await yamlAt(path)
      if (!read) continue
      const checked = checkDeclaration(read.data)
      if (!checked.ok) {
        problems.push({ path, message: "This file does not pass GPOHammer's schema.", errors: checked.errors })
        continue
      }
      if (checked.value.kind !== kind) {
        problems.push({ path, message: `This file is a ${checked.value.kind}, not a ${kind}, so it is skipped here.` })
        continue
      }
      found.push({ path, name: file.replace(YAML, ''), bytes: read.bytes, data: checked.value })
    }
    return found
  }

  const bindingsFile = await yamlAt('policy/bindings.yaml')
  // A reference GPO is bound in its own section (GPOHammer decision 572), read alike (decision 578).
  let guids: { gpo: Record<string, string>; wmi: Record<string, string>; reference: Record<string, string> } = {
    gpo: {},
    wmi: {},
    reference: {},
  }
  if (bindingsFile) {
    const checked = checkBindings(bindingsFile.data)
    if (checked.ok) {
      const b = checked.value as unknown as {
        gpo?: Record<string, string>
        'wmi-filter'?: Record<string, string>
        reference?: Record<string, string>
      }
      guids = { gpo: b.gpo ?? {}, wmi: b['wmi-filter'] ?? {}, reference: b.reference ?? {} }
    } else
      problems.push({
        path: 'policy/bindings.yaml',
        message: "This file does not pass GPOHammer's schema.",
        errors: checked.errors,
      })
  }

  const gpoFiles = await declarations('policy/gpos', 'gpo')
  const gpos = await Promise.all(
    gpoFiles.map(async (f): Promise<LoadedGpo> => {
      const hash = await sha256(f.bytes)
      return {
        definition: f.name,
        path: f.path,
        gpo: f.data as GpoDefinition,
        text: decode(f.bytes),
        sha256: hash,
        guid: guids.gpo[f.name] ?? guids.reference[f.name],
        ...(await savedReport(`reports/gpos/${f.name}.json`, hash, 'definition')),
      }
    }),
  )

  const linkOrders = (await declarations('policy/links', 'link-order')).map((f): LoadedLinkOrder => ({
    path: f.path,
    order: f.data as LinkOrder,
    text: decode(f.bytes),
    read: decode(f.bytes),
  }))
  const wmiFilters = (await declarations('policy/wmi-filters', 'wmi-filter')).map((f): LoadedWmiFilter => ({
    definition: f.name,
    path: f.path,
    filter: f.data as WmiFilterDefinition,
    guid: guids.wmi[f.name],
    text: decode(f.bytes),
  }))

  const blueprints: LoadedBlueprint[] = []
  for (const file of (await source.list(BLUEPRINTS)).filter((f) => YAML.test(f))) {
    const path = `${BLUEPRINTS}/${file}`
    const read = await yamlAt(path)
    if (!read) continue
    const checked = checkBlueprint(read.data)
    if (!checked.ok) {
      problems.push({ path, message: "This file does not pass GPOHammer's blueprint schema.", errors: checked.errors })
      continue
    }
    const name = file.replace(YAML, '')
    // The reader's rules beyond the schema (R9), script files read beside the blueprint.
    const scripts = new Map<string, string>()
    for (const s of scriptNames(read.data as Record<string, unknown>)) {
      const bytes = await source.read(`${BLUEPRINTS}/${s}`)
      if (bytes) scripts.set(s, scriptText(bytes))
    }
    // Each script folder an entry names, its whole tree (decision 628). Entries are read as parsed
    // data, so this does not depend on the generated type holding folder:.
    const trees = new Map<string, Map<string, Uint8Array>>()
    for (const e of folderEntries(read.data as Record<string, unknown>)) {
      const key = e.folder.toLowerCase()
      // A folder name is one name: never a path out of the blueprints folder.
      if (!trees.has(key) && !/[\\/]|^\.+$/.test(e.folder))
        trees.set(key, await readTree(source, `${BLUEPRINTS}/${e.folder}`))
    }
    const refused = checkBlueprintRules(
      decode(read.bytes),
      (s) => scripts.get(s),
      (f) => {
        const tree = trees.get(f.toLowerCase())
        return tree && tree.size > 0 ? tree : undefined
      },
    )
    for (const e of refused)
      problems.push({
        path: e.file ? `${BLUEPRINTS}/${e.file}` : path,
        message: `${e.line === null ? '' : `Line ${e.line}: `}${e.message}. GPOHammer refuses this blueprint.`,
      })
    blueprints.push({
      name,
      path,
      blueprint: checked.value,
      text: decode(read.bytes),
      refused,
      // Its settings report (R11), saved beside the GPOs' (GPOHammer decision 419).
      ...(await savedReport(`reports/blueprints/${name}.json`, await sha256(read.bytes), 'blueprint')),
    })
  }

  // Every scope in the domain, recorded by GPOHammer's scopes sync (R4, D58). Validate refuses a
  // link order for a scope the file does not record, so the Studio says so too.
  let recordedScopes: Scope[] | undefined
  const scopesFile = await yamlAt('policy/scopes.yaml')
  if (scopesFile) {
    const checked = checkScopesFile(scopesFile.data)
    if (checked.ok) recordedScopes = checked.value.scopes
    else
      problems.push({
        path: 'policy/scopes.yaml',
        message: "This file does not pass GPOHammer's scopes schema.",
        errors: checked.errors,
      })
  }
  // Team ownership, shown as labels only: the engine's validate holds the rules (decision 512 item 23).
  let teams: TeamsFile | undefined
  const teamsFile = await yamlAt('policy/teams.yaml')
  if (teamsFile) {
    const checked = checkTeamsFile(teamsFile.data)
    if (checked.ok) teams = checked.value
    else
      problems.push({
        path: 'policy/teams.yaml',
        message: "This file does not pass GPOHammer's teams schema.",
        errors: checked.errors,
      })
  }
  if (recordedScopes) {
    const known = new Set(recordedScopes.map((s) => s.dn.toLowerCase()))
    for (const l of linkOrders)
      if (!known.has(l.order.scope.toLowerCase()))
        problems.push({
          path: l.path,
          message: `policy/scopes.yaml does not record ${l.order.scope}, so GPOHammer's validate refuses this file. Check the DN, or merge the scopes sync's pull request if the scope is new.`,
        })
  }

  const [settings, lastApply] = await Promise.all([readSettings(source), readLastApply(source)])
  const empty = !bindingsFile && gpoFiles.length === 0 && linkOrders.length === 0 && wmiFilters.length === 0
  // A folder with no policy/ is not a clone's root; its missing settings file is not the problem.
  if (!empty) problems.unshift(...workingModeProblems(settings, lastApply))

  const byName = (a: { definition: string }, b: { definition: string }) => a.definition.localeCompare(b.definition)
  return {
    source: source.name,
    gpos: gpos.sort(byName),
    linkOrders,
    wmiFilters: wmiFilters.sort(byName),
    blueprints,
    scopes: scopeTree(
      linkOrders.map((l) => ({ dn: l.order.scope, item: l })),
      recordedScopes,
    ),
    recordedScopes,
    teams,
    settings,
    lastApply,
    problems,
    empty,
  }
}

/** Where a GPO is linked: each scope whose link order lists it, with its place in that order. */
export function linksOf(policy: Policy, definition: string) {
  return policy.linkOrders.flatMap((l) =>
    l.order.links.flatMap((link, i) => (link.gpo === definition ? [{ scope: l.order.scope, order: i + 1, link }] : [])),
  )
}
