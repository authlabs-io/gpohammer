// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// Checks GPOHammer's files against GPOHammer's own schemas (D7, D25). The generated types say
// what a file holds; Ajv says whether it is valid, including the schema's if/then rules.
import Ajv2020, { type ErrorObject, type ValidateFunction } from 'ajv/dist/2020'
import admxCatalogSchema from '../../../src/schema/admx-catalog.schema.json'
import bindingsSchema from '../../../src/schema/bindings.schema.json'
import blueprintSchema from '../../../src/schema/gpo-blueprint.schema.json'
import exportRequestSchema from '../../../src/schema/gpo-blueprint-export.schema.json'
import importRequestSchema from '../../../src/schema/gpo-blueprint-import.schema.json'
import declarationSchema from '../../../src/schema/gpohammer.schema.json'
import lastApplySchema from '../../../src/schema/last-apply.schema.json'
import lastMirrorSchema from '../../../src/schema/last-mirror.schema.json'
import proposalSchema from '../../../src/schema/proposal.schema.json'
import resultSchema from '../../../src/schema/result.schema.json'
import scopesSchema from '../../../src/schema/scopes.schema.json'
import teamsSchema from '../../../src/schema/teams.schema.json'
import settingsSchema from '../../../src/schema/settings.schema.json'
import watcherTickSchema from '../../../src/schema/watcher-tick.schema.json'
import type { AdmxCatalogLine } from '@/generated/admx-catalog'
import type { Bindings } from '@/generated/bindings'
import type { GpoBlueprint } from '@/generated/blueprint'
import type { GpoBlueprintExport } from '@/generated/blueprint-export'
import type { GpoBlueprintImport } from '@/generated/blueprint-import'
import type { Declaration } from '@/generated/declaration'
import type { LastApply } from '@/generated/last-apply'
import type { LastMirror } from '@/generated/last-mirror'
import type { Proposal } from '@/generated/proposal'
import type { WatcherTick } from '@/generated/watcher-tick'
import type { RunResultJson, SettingsReportRow } from '@/generated/result'
import type { ScopesFile } from '@/generated/scopes'
import type { TeamsFile } from '@/generated/teams'
import type { SettingsFile } from '@/generated/settings'

// strict: false because the schemas carry GPOHammer's own x-* keywords (labels, units, keywords).
const ajv = new Ajv2020({ allErrors: true, strict: false })

export type Checked<T> = { ok: true; value: T } | { ok: false; errors: ErrorObject[] }

/**
 * A schema's validator, compiled once by `$id`: a schema another refers to by its `$id` (the result,
 * from last-apply) is then registered, and compiling it again does not clash.
 */
function compiled(schema: { $id?: string }): ValidateFunction {
  const id = schema.$id
  if (!id) return ajv.compile(schema)
  const found = ajv.getSchema(id)
  if (found) return found
  ajv.addSchema(schema)
  return ajv.getSchema(id)!
}

/** One of a schema's `$defs`, by the schema's `$id`: a shape GPOHammer publishes inside another file. */
function compiledDef(schema: { $id?: string }, def: string): ValidateFunction {
  compiled(schema)
  const found = ajv.getSchema(`${schema.$id}#/$defs/${def}`)
  if (!found) throw new Error(`${schema.$id} has no $defs/${def}`)
  return found
}

function checker<T>(schema: object, needs: object[] = [], def?: string): (data: unknown) => Checked<T> {
  let validate: ValidateFunction | undefined
  return (data) => {
    if (!validate) {
      for (const s of needs) compiled(s) // compiled on first use: the declaration schema is 355 KB
      validate = def ? compiledDef(schema, def) : compiled(schema)
    }
    return validate(data) ? { ok: true, value: data as T } : { ok: false, errors: validate.errors ?? [] }
  }
}

export const checkDeclaration = checker<Declaration>(declarationSchema)
export const checkBindings = checker<Bindings>(bindingsSchema)
export const checkBlueprint = checker<GpoBlueprint>(blueprintSchema)
export const checkImportRequest = checker<GpoBlueprintImport>(importRequestSchema)
export const checkExportRequest = checker<GpoBlueprintExport>(exportRequestSchema)
export const checkRunResult = checker<RunResultJson>(resultSchema)
/** One row of `Get-SettingsReport`, as saved in `reports/gpos/<definition>.json` (R6, D21). */
export const checkReportRow = checker<SettingsReportRow>(resultSchema, [], 'settingsReportRow')
/** `policy/scopes.yaml`: every scope by DN and objectGUID (R4). */
export const checkScopesFile = checker<ScopesFile>(scopesSchema)
/** `policy/teams.yaml`: which team owns what (GPOHammer decision 512). */
export const checkTeamsFile = checker<TeamsFile>(teamsSchema)
/** `policy/gpohammer.yaml`: how GPOHammer runs on the folder (R15). */
export const checkSettingsFile = checker<SettingsFile>(settingsSchema)
/** `policy/last-apply.json`, the watcher's last apply; its Result is a run result (R15). */
export const checkLastApply = checker<LastApply>(lastApplySchema, [resultSchema])
/** `.gpohammer/watcher-tick.json`, written by the watcher at the end of every tick (R20). */
export const checkWatcherTick = checker<WatcherTick>(watcherTickSchema)
/** `.gpohammer/last-mirror.json`, written by a mirror run after every run past the role check (PRD-0038). */
export const checkLastMirror = checker<LastMirror>(lastMirrorSchema)
/** `.gpohammer/proposals/<id>.json`, written by Propose and read by Invoke-Proposal (decision 496). */
export const checkProposal = checker<Proposal>(proposalSchema)
/** One line of `.gpohammer/admx-catalog.json` (JSON Lines): the header or one entry. */
export const checkAdmxCatalogLine = checker<AdmxCatalogLine>(admxCatalogSchema)

/** What a reader says of a result an older GPOHammer wrote (decision 502): FormatVersion 1 is refused. */
export const OLDER_RESULT_MESSAGE = 'This plan was written by an older GPOHammer; run plan again.'

/** True when `data` is a run result of FormatVersion 1, to check before the schema (decision 502). */
export const isOlderResult = (data: unknown): boolean =>
  typeof data === 'object' && data !== null && (data as { FormatVersion?: unknown }).FormatVersion === 1
